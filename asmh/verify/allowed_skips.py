"""CR-0080: a person may allow one named test of a library's own suite to skip itself (level 1 of a native product, P2C-09).

``native.allowed_skips`` of the trusted product configuration lists signed records (:data:`FORMAT`). One record is about one test and binds

* the **version**: the declaration of the test itself, found in the code (:mod:`asmh.verify.test_declarations`), with the digest of its source and of the
  file it stands in. A name in a comment, a text or another suite is no declaration. A candidate that changed the file, or in which more than one
  place may declare the test, has no allowance;
* the **scope**: the digest of the product configuration it was given for (:func:`scope_of`: how it is built, installed and tested);
* the **basis**: the digest of the project's approved MANDATORY requirements (version and text of each) and of every protected test in force with the
  requirement, criterion and obligation it traces to (:func:`basis`). Whoever signs has that set before them; when anything of it changes, the
  allowance ends and a person decides again;
* the **reason**, why **no mandatory requirement** rests on the test, and the two dates, at most :data:`MAX_DAYS` apart.

It is signed on the approver's own machine (``tools/reviewer_cli.py allow-skip``) with an ACTIVE key of the reviewer register in one of
:data:`SIGNER_ROLES`; the register refuses a builder's identity. The plane checks the signature against its own register each time the suite
runs (``NativeToolchain.skip_trust``): with no register, no allowance counts. An allowed skip is a named exclusion in the signed evidence and
never a pass, and it changes level 1 only: protected tests, mutants, journeys and gates know nothing of it. A test that an approved MANDATORY
requirement names is not eligible, whatever was signed.
"""
from __future__ import annotations

import json
import re
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import PolicyDenied, ReadView, ValidationError, bytes_digest, record_digest, thaw
from asmh.verify import test_declarations as TD

FORMAT = "asmh-allowed-skip/2"
MAX_DAYS = 90
SIGNER_ROLES = ("OWNER_APPROVER", "INDEPENDENT_VERIFIER")
FIELDS = ("format", "test", "file", "file_digest", "declaration", "scope", "basis", "reason", "why_not_mandatory", "approved", "expires", "reviewer")


def scope_of(product: Mapping[str, Any]) -> str:
    """What of the product configuration an allowance is for: everything that says which suite runs, on what."""
    return scope_run(product.get("build_command"), product.get("native") or {})


def scope_run(build_command: Any, native: Mapping[str, Any]) -> str:
    """:func:`scope_of` of the commands and archives a verifier has in hand, so that it compares what it runs and not what it was told (V-WDD-04)."""
    return record_digest({"build_command": list(build_command or ()), "artifact": native.get("artifact"), "install_script": native.get("install_script"),
                          **{k: list(native.get(k) or ()) for k in ("test_command", "test_archives")}})


def _problem(body: Any) -> str | None:
    if not isinstance(body, Mapping) or set(body) != set(FIELDS) or body["format"] != FORMAT:
        return f"an allowance is an {FORMAT} record with exactly {list(FIELDS)}"
    if not all(isinstance(body[k], str) and body[k].strip() for k in FIELDS if k not in ("reviewer", "declaration")):
        return "every field of an allowance is a text that says something"
    if body["file"].startswith("/") or ".." in Path(body["file"]).parts or not re.fullmatch(r"sha256:[0-9a-f]{64}", body["file_digest"]):
        return "an allowance names the test's file in the repository and its sha256 digest"
    d = body["declaration"]
    if not isinstance(d, Mapping) or set(d) != set(TD.KEYS) or d["form"] not in TD.FORMS or not isinstance(d["macros"], Mapping) \
            or not re.fullmatch(r"sha256:[0-9a-f]{64}", str(d["source_digest"])):
        return f"an allowance holds the declaration of the test: {list(TD.KEYS)}"
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", body["basis"]):
        return "an allowance names the digest of the mandatory requirements and protected tests it was given for"
    try:
        ok = timedelta(0) <= date.fromisoformat(body["expires"]) - date.fromisoformat(body["approved"]) <= timedelta(days=MAX_DAYS)
    except ValueError:
        ok = False
    return None if ok else f"an allowance has two dates at most {MAX_DAYS} days apart"


def allowance(product: Mapping[str, Any], *, test: str, file: str, files: Iterable[str], root: Path, for_basis: Mapping[str, Any],
              reason: str, why_not_mandatory: str, days: int, credential: Any, today: date | None = None) -> dict:
    """The body the approver signs; ``files``: the tracked files of their checkout at ``root``; ``for_basis``: the set (:func:`basis`) as they read it."""
    if credential.role not in SIGNER_ROLES:
        raise PolicyDenied(f"a skip is allowed with a key in one of {list(SIGNER_ROLES)}, not {credential.role}")
    found = declaration(test, files, root)
    if found["file"] != file:
        raise ValidationError(f"{file} does not declare the test {test!r}: {found['file']} does")
    if set(for_basis) != {"requirements", "tests"}:
        raise ValidationError("the set an allowance is given for holds the mandatory requirements and the protected tests in force")
    if ids := _named({"test": test, "file": file}, {r: str(q["says"]) for r, q in for_basis["requirements"].items()}):
        raise PolicyDenied(f"the mandatory requirement {', '.join(ids)} names the test, so nobody can leave it out")
    day = today or datetime.now(timezone.utc).date()
    body = {"format": FORMAT, "test": test, "file": file, "file_digest": found["file_digest"],
            "declaration": {k: found[k] for k in TD.KEYS}, "scope": scope_of(product),
            "basis": record_digest(thaw(dict(for_basis))), "reason": reason,
            "why_not_mandatory": why_not_mandatory, "approved": str(day), "expires": str(day + timedelta(days=days)),
            "reviewer": {"identity": credential.identity, "role": credential.role, "key_id": credential.key_id}}
    if why := _problem(body):
        raise ValidationError(why)
    return body


def phrase_of(body: Mapping[str, Any]) -> str:
    return "ALLOW SKIP " + record_digest(dict(body)).split(":", 1)[1][:16]


def sign(body: Mapping[str, Any], credential: Any, confirm: Callable[[str], str]) -> dict:
    phrase = phrase_of(body)
    typed = confirm(json.dumps(body, indent=1, sort_keys=True) + "\nThis test will not run and will not count as passed.\n\nType exactly: " + phrase + "\n")
    if not isinstance(typed, str) or typed.strip() != phrase:
        raise PolicyDenied("the approver did not confirm this exact allowance; nothing signed")
    return {"body": dict(body), "confirmation": {"phrase": phrase, "method": "interactive"}, "signature": credential.sign(dict(body))}


def records(entries: Any, test_command: Any) -> list[dict]:
    """The configuration's list, by its form; who signed is judged when the suite runs (:func:`refusal`)."""
    if entries is None:
        return []
    if not isinstance(entries, (list, tuple)) or not test_command or not all(isinstance(e, Mapping) for e in entries):
        raise ValidationError("native allowed_skips is a list of signed allowances (CR-0080) for the tests of the test_command")
    for e in entries:
        if why := _problem(e.get("body")):
            raise ValidationError(f"native allowed_skips: {why}")
    if len({e["body"]["test"] for e in entries}) != len(entries):
        raise ValidationError("native allowed_skips names each test once")
    return [json.loads(json.dumps(dict(e))) for e in entries]


def said(requirement: Mapping[str, Any]) -> dict:
    """{version, everything it says} of one requirement, for the basis of an allowance."""
    return {"version": int(requirement.get("version", 1)), "says": json.dumps([requirement.get(k) for k in ("title", "statement", "target")] + [
        {k: c.get(k) for k in ("given", "when", "then")} for c in requirement.get("acceptance_criteria") or ()], default=str)}


def mandatory_requirements(view: ReadView, project_id: str) -> dict[str, dict]:
    """{requirement: {version, everything it says}} of the project's approved MANDATORY requirements."""
    return {p.entity_id: said(p.data) for p in view.projections("requirement")
        if p.data.get("project_id") == project_id and p.state == "APPROVED" and p.data.get("priority") == "MANDATORY"}


def basis(mandatory: Mapping[str, Mapping], tests: Iterable[Mapping]) -> dict:
    """What an allowance is bound to: the approved mandatory requirements and what every protected test in force (rows of
    ProtectedStore.inventory) traces to. The verifier reads the tests from its own store, wherever it runs."""
    return {"requirements": {r: {"version": q["version"], "says": q["says"]} for r, q in sorted(mandatory.items())},
            "tests": {t["handle"]: {k: thaw(t[k]) for k in ("requirement", "criterion", "obligation_id", "file_digest")}
                      for t in sorted(tests, key=lambda t: str(t["handle"])) if not t["stale"]}}


def shown(b: Mapping[str, Any]) -> str:
    """The set for the person who signs for it: that none of these requirements rests on the test is what they state."""
    return "\n".join(["The approved mandatory requirements:", *(f"  {r} version {q['version']}: {q['says']}" for r, q in b["requirements"].items()),
                      "The protected tests in force:", *(f"  {h} for {t['criterion']} ({t['obligation_id']})" for h, t in b["tests"].items()), ""])


def _basis_problem(b: Mapping[str, Any], now: Mapping[str, Mapping]) -> str | None:
    """Why the set in force is not the one the allowance was signed for."""
    for h, t in now["tests"].items():        # the store's own word against what was handed over as the mandatory requirements
        r = t["requirement"]
        if r["id"] in now["requirements"] and now["requirements"][r["id"]]["version"] != r["version"]:
            return f"the mandatory requirement {r['id']} is not at the version {r['version']} that the protected test {h} was admitted for"
    return None if b["basis"] == record_digest(thaw(dict(now))) else \
        "the approved mandatory requirements or the protected tests that trace to them have changed since it was signed"


def _words(text: str) -> tuple[str, ...]:
    """The words of a name or a text, without case and separators: gpu::render, gpu.render, GPU/Render and GpuRender are one name."""
    return tuple(w.casefold() for w in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+|[^\W\d_A-Za-z]+", text))


def _opens(t: str) -> int:
    """Where the bracket that ends ``t`` was opened; 0: it ends with none."""
    pair = {"]": "[", ")": "(", ">": "<"}.get(t[-1:])
    depth = 0
    for i in range(len(t) - 1, -1, -1) if pair else ():
        depth += (t[i] == t[-1]) - (t[i] == pair)
        if not depth:
            return i
    return 0


def _without_parameters(test: str) -> str:
    """The full name without what a run adds to it: the values of its parameters (``draws[1.5]``), their index (``draws/3``) and its types
    (``draws<float>``, ``draws(int)``). No file says those."""
    t = test.rstrip()
    while True:
        if m := re.search(r"(?<=[^\s])\s*(?:::|\.|/)\s*\d+\Z", t):
            t = t[:m.start()]
        elif (at := _opens(t)) and t[:at].rstrip()[-1:] not in ("", ":", ".", "/"):
            t = t[:at].rstrip()
        else:
            return t


def _own_name(test: str) -> str:
    """The case's own name in the full one: the last part that is no number."""
    parts = [p for p in re.split(r"::|\.|/", _without_parameters(test)) if p.strip()]
    return next((p for p in reversed(parts) if not p.strip().isdigit()), test)


def declaration(test: str, files: Iterable[str], root: Path) -> dict:
    """The one declaration of the test among the ``files`` of a version at ``root``, with the digest of its file; ValidationError: none that is certain."""
    def content(name: str) -> bytes | None:
        f = root / name
        return f.read_bytes() if f.is_file() and not f.is_symlink() else None
    found = TD.declared(_without_parameters(test).strip(), _own_name(test).strip(), files, content)
    return {**found, "file_digest": bytes_digest((root / found["file"]).read_bytes())}


def _named(body: Mapping[str, Any], texts: Mapping[str, str]) -> list[str]:
    whole = re.sub(r"(?<!\w)DISABLED_", "", _without_parameters(body["test"]))                    # what GoogleTest writes before a test it skips
    last = _own_name(whole)
    names = {body["test"], body["file"], Path(body["file"]).name} | ({last} if re.search(r"[_\d]|[a-z][A-Z]", last) else set())
    for w in (whole, re.sub(r"(?:::|\.|/)\s*\d+\s*(?=::|\.|/)", "", whole)):                          # Typed/0.draws is also said as Typed.draws
        names |= {n for m in re.finditer(r"::|\.|/|\A", w) if (n := w[m.end():]) != last}         # Gfx/Draw.draws and Draw.draws
    if last in body["test"] and (run := body["test"][body["test"].rindex(last):]) != last:
        names.add(run)                                                                          # draws[1.5]
    wanted = {"".join(_words(n)) for n in names}
    wanted |= {"".join(w) for k in ("test", "case") if (o := _words(last)) for w in ((*o, k), (k, *o))}   # one plain word names the case beside such a word only

    def says(text: str) -> bool:
        """Whether some words in a row, written without anything between them, are such a name: gpu::render, gpurender and GPU render are one."""
        t, longest = _words(text), max(map(len, wanted), default=0)
        for i in range(len(t)):
            joined = ""
            for w in t[i:]:
                joined += w
                if joined in wanted:
                    return True
                if len(joined) > longest:
                    break
        return False
    return sorted(r for r, t in texts.items() if says(t))


def refusal(record: Mapping[str, Any], *, trust: Any, scope: str, files: Iterable[str], root: Path, now: Mapping[str, Mapping],
            today: date | None = None) -> str | None:
    """Why this allowance does not count for the candidate at ``root`` (None: it does). ``now``: the set in force (:func:`basis`)."""
    b, day = record["body"], today or datetime.now(timezone.utc).date()
    r = b["reviewer"] if isinstance(b["reviewer"], Mapping) else {}
    if trust is None:
        return "no reviewer register is composed, so nobody's signature can be checked"
    if r.get("role") not in SIGNER_ROLES:
        return f"it is signed in the role {r.get('role')}, not in one of {list(SIGNER_ROLES)}"
    if (record.get("confirmation") or {}).get("phrase") != phrase_of(b):
        return "it has no confirmation of its exact content"
    try:
        trust.verify(str(r.get("identity")), str(r["role"]), str(r.get("key_id")), b, record.get("signature"), "allowed skip")
    except (PolicyDenied, ValidationError) as e:
        return f"its signature does not count: {e}"
    if b["scope"] != scope:
        return "it was given for another product configuration"
    if not date.fromisoformat(b["approved"]) <= day <= date.fromisoformat(b["expires"]):
        return f"it is in force from {b['approved']} to {b['expires']} only"
    files, f = set(files), root / b["file"]
    if b["file"] not in files or f.is_symlink() or not f.is_file() or bytes_digest(f.read_bytes()) != b["file_digest"]:
        return f"{b['file']} is not the version of the test it was given for"
    try:
        found = declaration(b["test"], files, root)
    except ValidationError as e:
        return str(e)
    if found["file"] != b["file"] or {k: found[k] for k in TD.KEYS} != thaw(dict(b["declaration"])):
        return f"the test is declared as {found['file']}:{found['line']} {found['text']}, and that is not the declaration it was given for"
    if ids := _named(b, {r: q["says"] for r, q in now["requirements"].items()}):
        return f"the mandatory requirement {', '.join(ids)} names the test, so it cannot be left out"
    return _basis_problem(b, now)


__all__ = ["FORMAT", "MAX_DAYS", "SIGNER_ROLES", "allowance", "basis", "declaration", "mandatory_requirements", "phrase_of", "records", "refusal", "said", "scope_of", "scope_run", "shown", "sign"]
