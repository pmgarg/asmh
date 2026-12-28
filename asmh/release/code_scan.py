"""What the code of a release says to static analysis (SEC-1: SAST and secrets; QLT-2: static analysis), over the files the release file
holds: those of the commit, and those of the build result that are not one of them byte for byte.

Ruff reads Python, Biome reads JavaScript, TypeScript and the scripts inside HTML, Trivy looks for secrets in every text file. They are the
pinned binaries of asmh.release.scanners, without network. The candidate configures none of them: its files are copied under names of their own,
so no configuration, ignore file or folder name of the candidate is seen; Ruff ignores `noqa`; a Biome suppression is itself a finding.

Which findings block is `BLOCKING` and `DEFECTS`, an owner's list (CR-0132). What nobody analysed is told in `open`, and an open scan is no PASS:
a file of another language, a file its analyser cannot read, something the start command runs that is no code file. The two scripts that build
and install the product are named and not analysed: they run once, before the product does, and where they run nothing leads out.

What it does not see: data flow between functions, and a secret inside a picture or another binary file."""
from __future__ import annotations

import json
import tarfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

from asmh.core.api import Unavailable, ValidationError, bounded, workdirs
from asmh.release import scanners
from asmh.release.bundle import MAX_MEMBERS, MAX_UNPACKED, SOURCE, Release, unpack

PYTHON = frozenset({".py", ".pyw", ".pyi"})
SCRIPT = frozenset({".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".html", ".htm"})
DATA = frozenset({".md", ".rst", ".txt", ".json", ".jsonl", ".yaml", ".yml", ".toml", ".cfg", ".ini", ".conf", ".csv", ".tsv", ".css", ".sql", ".lock", ".xml",
                  ".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".avif", ".woff", ".woff2", ".ttf", ".otf", ".pdf", ".map", ".typed", ".pem", ".crt"})
NO_SUFFIX = frozenset({"license", "licence", "notice", "copying", "authors", "readme", "changelog", "version", "makefile", "dockerfile", ".gitignore",
                       ".gitattributes", ".dockerignore", ".editorconfig", "codeowners", "metadata", "wheel", "record", "installer"})
# rule: what it finds. Only rules that name a way in or a broken protection; the rest of a rule set is reported and does not block
BLOCKING: Mapping[str, str] = {
    **{f"S{n}": w for n, w in {
        102: "exec of a text", 105: "a password in the code", 106: "a password in the code", 107: "a password in the code", 201: "Flask in debug mode",
        202: "an archive unpacked without a check of its names", 301: "pickle of foreign data", 302: "marshal of foreign data", 305: "a cipher mode that leaks",
        304: "a broken cipher", 306: "mktemp", 307: "eval of a text", 312: "telnet", 321: "ftp", 323: "a TLS context without checks", 324: "a broken hash",
        501: "TLS without certificate check", 502: "an old TLS version", 503: "an old TLS version", 504: "TLS without a version", 506: "yaml.load of foreign data",
        507: "SSH without host key check", 508: "SNMP without security", 509: "SNMP without encryption", 602: "a shell with a composed command",
        604: "a shell with a composed command", 605: "a shell with a composed command", 608: "SQL put together from text", 609: "a wildcard in a shell command",
        610: "extra SQL", 611: "raw SQL", 612: "logging configured from the network", 701: "templates without escaping", 702: "templates without escaping",
        704: "markup marked as safe"}.items()},
    "security/noGlobalEval": "eval of a text", "security/noDangerouslySetInnerHtml": "markup set without escaping",
    "security/noDangerouslySetInnerHtmlWithChildren": "markup set without escaping", "security/noScriptUrl": "a script as an address"}
DEFECTS = ("E9", "F50", "F52", "F601", "F602", "F621", "F622", "F632", "F633", "F7", "F82")   # code that cannot do what it says
MARK = "biome-ignore"
BIOME_RULES = {"files": {"ignoreUnknown": False}, "assist": {"enabled": False}, "formatter": {"enabled": False}, "linter": {"rules": {
    "preset": "none", "security": {r.removeprefix("security/"): "error" for r in BLOCKING if r.startswith("security/")}}}}
# Trivy leaves these places out by itself; every one of them is part of the release
EVERYWHERE = {"disable-allow-rules": ["tests", "examples", "vendor", "usr-dirs", "locale-dir", "markdown", "node.js", "golang", "python", "rubygems",
                                      "wordpress", "anaconda"]}


@dataclass
class Scan:
    findings: list[str] = field(default_factory=list)           # they block SEC-1
    defects: list[str] = field(default_factory=list)            # they fail QLT-2
    open: list[str] = field(default_factory=list)               # what has no answer
    noted: list[str] = field(default_factory=list)              # said and not blocking
    tools: dict[str, str] = field(default_factory=dict)


def _kind(path: Path, name: str, exempt: frozenset[str]) -> str | None:
    """python | script | data | exempt | None: nobody here can analyse it."""
    low, suffix = path.name.lower(), path.suffix.lower()
    if name in exempt:
        return "exempt"
    if suffix in PYTHON:
        return "python"
    if suffix in SCRIPT:
        return "script"
    with open(path, "rb") as f:
        head = f.read(256)
    if head.startswith(b"#!"):
        return "python" if b"python" in head.splitlines()[0] else None
    if suffix == ".svg":
        return None if b"<script" in path.read_bytes().lower() else "data"
    return "data" if suffix in DATA or low in NO_SUFFIX or not head else None


def _by_build(runtime: Mapping[str, Any]) -> frozenset[str]:
    """The scripts of the build and install steps."""
    words = [*((runtime.get("build") or {}).get("command") or []), str((runtime.get("install") or {}).get("script") or "")]
    return frozenset(w.removeprefix("./") for w in map(str, words) if w.endswith(".sh"))


def scan(release: Release) -> Scan:
    out, root = Scan(), release.root / SOURCE
    exempt, started = _by_build(release.runtime), {str(w) for w in (release.runtime.get("startup") or {}).get("command") or []}
    with workdirs.held("release-scan") as work:
        named: dict[str, str] = {}
        files = [(p, p.relative_to(root).as_posix()) for p in _files(root)]
        known = {bounded.sha256(p).digest() for p, _ in files if not p.is_symlink()}
        files += [(p, n) for p, n in _built(release, Path(work) / "built", out) if p.is_symlink() or bounded.sha256(p).digest() not in known]
        at = {k: Path(work) / k for k in ("python", "script", "text", "rules")}
        for d in at.values():
            d.mkdir()
        for n, (p, name) in enumerate(files):
            if p.is_symlink():
                out.open.append(f"{name}: a link")
                continue
            kind, data = _kind(p, name, exempt), p.read_bytes()
            key = f"{n:06d}"
            named[key] = name
            (at["text"] / f"{key}.txt").write_bytes(data)
            if kind is None:
                out.open.append(f"{name}: no analyser here reads it")
            elif kind == "exempt":
                out.noted.append(f"{name} was not analysed: it builds or installs")
            elif kind == "data":
                if any(name == w.removeprefix("./") or w.endswith("/" + name) for w in started):
                    out.open.append(f"{name}: the start command names it and no analyser reads it")
            else:
                suffix = p.suffix.lower() if p.suffix.lower() in PYTHON | SCRIPT else ".py"
                (at[kind] / (key + suffix)).write_bytes(data)
                if kind == "script" and MARK.encode() in data:
                    out.findings.append(f"{name}: it turns the analyser off ({MARK})")
        _python(at["python"], named, out)
        _script(at["script"], at["rules"], named, out)
        _secrets(at["text"], at["rules"], named, out)
    return out


def _files(root: Path) -> list[Path]:
    return sorted(p for p in root.rglob("*") if p.is_file() or p.is_symlink())


def _built(release: Release, to: Path, out: Scan) -> list[tuple[Path, str]]:
    """The files of the build result under names that say where they are from."""
    name = release.artifact.name
    if zipfile.is_zipfile(release.artifact):
        with zipfile.ZipFile(release.artifact) as z:
            if len(z.infolist()) > MAX_MEMBERS or sum(i.file_size for i in z.infolist()) > MAX_UNPACKED:
                raise ValidationError(f"the build result {name} is larger than anybody unpacks")
            z.extractall(to)
    elif tarfile.is_tarfile(release.artifact):
        with open(release.artifact, "rb") as f:
            unpack(f, to)
    else:
        return [(release.artifact, f"{name} (the build result)")]
    return [(p, f"{name}/{p.relative_to(to).as_posix()}") for p in _files(to)]


def _python(at: Path, named: Mapping[str, str], out: Scan) -> None:
    files = sorted(at.iterdir())
    if not files:
        return
    path, out.tools[scanners.RUFF] = scanners.scanner(scanners.RUFF)
    for r in scanners.asked("the analyser of Python", [path, "check", "--isolated", "--no-cache", "--ignore-noqa", "--no-respect-gitignore", "--select", "S,E9,F",
                                                       "--target-version", "py312", "--output-format", "json", "--exit-zero", str(at)], shape=list):
        code = r["code"] if r["code"] not in (None, "invalid-syntax") else None
        where = f"{named[Path(r['filename']).stem]}:{(r.get('location') or {}).get('row', 0)}"
        if code is None or code.startswith("E9"):
            out.open.append(f"{where}: it is no Python the analyser can read")
            out.defects.append(f"{where}: {code or 'syntax'} {r['message']}")
        elif code in BLOCKING:
            out.findings.append(f"{where}: {code} {BLOCKING[code]}")
        elif code.startswith(DEFECTS):
            out.defects.append(f"{where}: {code} {r['message']}")
        elif code.startswith("S") and code != "S101":
            out.noted.append(f"{where}: {code}")


def _script(at: Path, rules: Path, named: Mapping[str, str], out: Scan) -> None:
    files = sorted(at.iterdir())
    if not files:
        return
    path, out.tools[scanners.BIOME] = scanners.scanner(scanners.BIOME)
    (rules / "biome.json").write_text(json.dumps(BIOME_RULES))
    doc = scanners.asked("the analyser of JavaScript", [path, "lint", f"--config-path={rules}", "--reporter=json", "--max-diagnostics=none", *map(str, files)],
                         accepted=(0, 1))
    said = doc["summary"]
    if said["changed"] + said["unchanged"] != len(files) or said["skipped"] or said["diagnosticsNotPrinted"]:
        raise Unavailable(f"the analyser of JavaScript read {said['unchanged']} of {len(files)} files")
    for d in doc["diagnostics"]:
        where = named.get(Path(str((d.get("location") or {}).get("path"))).stem, "a script")
        rule = str(d["category"]).removeprefix("lint/")
        if rule in BLOCKING:
            out.findings.append(f"{where}: {rule} {BLOCKING[rule]}")
        else:
            out.open.append(f"{where}: {rule}: the analyser cannot read it")
            out.defects.append(f"{where}: {rule}")


def _secrets(at: Path, rules: Path, named: Mapping[str, str], out: Scan) -> None:
    path, out.tools[scanners.TRIVY] = scanners.scanner(scanners.TRIVY)
    (rules / "secret.yaml").write_text(json.dumps(EVERYWHERE))
    (rules / "none").write_text("")
    doc = scanners.asked("the scanner for secrets", [path, "fs", "--scanners", "secret", "--offline-scan", "--skip-version-check", "-q", "--format", "json",
                                                     "--cache-dir", str(rules / "cache"), "--secret-config", str(rules / "secret.yaml"), "--ignorefile",
                                                     str(rules / "none"), str(at)])
    for r in doc.get("Results") or []:
        out.findings += [f"{named[Path(r['Target']).stem]}:{s.get('StartLine', 0)}: a secret ({s['RuleID']})" for s in r.get("Secrets") or []]


__all__ = ["BLOCKING", "DEFECTS", "Scan", "scan"]
