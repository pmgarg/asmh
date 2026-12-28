"""The two pinned scanners of the build service: Syft writes the SBOM, Trivy compares it with a vulnerability database.

Each is pinned as the tools of the policy path are (asmh.security: release version and SHA-256 of the exact binary, per platform) and used
only when its digest matches at that moment. They are published as archives, so both digests are pinned: the archive's, checked before it is
opened, and the binary's, checked at every use. The vulnerability database has no pin, because it changes every few hours: its own date and
its digest go into the signed report, and a report over an old one refuses the deployment (trust policy v3, 24 hours).

  python -m asmh.release.scanners            fetches what is missing and today's database (needs the network; the build service does not)"""
from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tarfile
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from asmh.core.api import Unavailable, bounded, bytes_digest, utc_of
from asmh.security.api import host_platform, tool_cache

SYFT, TRIVY = "syft", "trivy"
DATABASE = ("mirror.gcr.io/aquasec/trivy-db:2", "ghcr.io/aquasecurity/trivy-db:2")
MAX_ARCHIVE = 512 << 20
TIMEOUT_S = 300


@dataclass(frozen=True)
class PinnedScanner:
    version: str
    url: str
    archive_sha256: str
    binary_sha256: str


_SYFT = "https://github.com/anchore/syft/releases/download/v1.58.0/syft_1.58.0_"
_TRIVY = "https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_"
PINS: dict[str, dict[str, PinnedScanner]] = {
    "linux-amd64": {
        SYFT: PinnedScanner("1.58.0", _SYFT + "linux_amd64.tar.gz", "8bf6b1b9f1cd0b9eaca595f8f4b45f5d2815850a5b0f78d31fac0023772d24e8",
                            "13015b73402eaea5fb8eb3d681b8f7e687a1eb430d9a29e98cdb53c5d47affbc"),
        TRIVY: PinnedScanner("0.77.0", _TRIVY + "Linux-64bit.tar.gz", "c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6",
                             "ced1c210b96d6c27142c6d08b2abcd5a818cc3248c9d98deb23e8f93ed39ac37")},
    "darwin-arm64": {
        SYFT: PinnedScanner("1.58.0", _SYFT + "darwin_arm64.tar.gz", "24818be31c9473ad791e80802412e0942da8a2747facb53432b0c3053a699053",
                            "d7b824a5dcd4eba120de94fa025c1322c128a3e39882562295d89ab946cc44a4"),
        TRIVY: PinnedScanner("0.77.0", _TRIVY + "macOS-ARM64.tar.gz", "83a0ed9b360e31c07b9bdfed3dadea01136f83fbe3b7f6f57112b2aa033783c5",
                             "eb265d494ade6a6a90dbd0af98b3443e4c8787bd3e2b6f2c7863d73b253a84b2")},
    "darwin-amd64": {
        SYFT: PinnedScanner("1.58.0", _SYFT + "darwin_amd64.tar.gz", "2c9a9b71cc4437e3cf32a4f1ff05867cb4afc8a8f7fa93ee1dc4dcd6de632cc4",
                            "c43346417153b2b3827463dc2a61f65a83f88b1d49ed44dcd0da1fefa943440b"),
        TRIVY: PinnedScanner("0.77.0", _TRIVY + "macOS-64bit.tar.gz", "80418b41b3371b2013a28d438f6051e0d430ba6619a71efb4bcb423b367fdfd7",
                             "69e43765711ff4137e41b06c504a0883c13d526ffe49e05dcd07e04a13acf0a9")}}


def _pin(name: str) -> tuple[PinnedScanner, Path]:
    pin = PINS[host_platform()][name]
    return pin, tool_cache() / f"{name}-{pin.version}-{host_platform()}"


def scanner(name: str) -> tuple[str, str]:
    """(path, version) of the pinned scanner, its digest read now."""
    pin, path = _pin(name)
    if not path.is_file():
        raise Unavailable(f"{name} {pin.version} is not installed at {path} (python -m asmh.release.scanners)")
    if (got := bounded.sha256(path).hexdigest()) != pin.binary_sha256:
        raise Unavailable(f"{name} at {path} has digest {got}, pinned {pin.binary_sha256}")
    return str(path), pin.version


@dataclass(frozen=True)
class Database:
    root: Path                                 # Trivy's cache directory; the database is <root>/db/trivy.db
    updated_at: str                            # its own date
    digest: str


def database(root: Path) -> Database:
    db, meta = Path(root) / "db" / "trivy.db", Path(root) / "db" / "metadata.json"
    try:
        updated = str(json.loads(meta.read_text("utf-8"))["UpdatedAt"])[:19] + "Z"          # it is written with nanoseconds
        if utc_of(updated) is None:
            raise ValueError("the database has no date")
        digest = "sha256:" + bounded.sha256(db).hexdigest()
    except (OSError, ValueError, KeyError, TypeError) as e:
        raise Unavailable(f"no vulnerability database at {db.parent}: {type(e).__name__} (python -m asmh.release.scanners)") from None
    return Database(Path(root), updated, digest)


def _asked(what: str, cmd: list[str]) -> dict[str, Any]:
    """The JSON answer of a scanner that has no network and none of this process's environment."""
    env = {"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "SYFT_CHECK_FOR_APP_UPDATE": "false"}
    try:
        r = bounded.run(cmd, timeout=TIMEOUT_S, env=env)
        doc = json.loads(r.stdout) if r.returncode == 0 else None
    except (OSError, ValueError, subprocess.TimeoutExpired) as e:
        raise Unavailable(f"{what} gave no answer: {type(e).__name__}") from None
    if not isinstance(doc, dict):
        raise Unavailable(f"{what} failed ({r.returncode}): {r.stderr.decode(errors='replace')[-400:]}")
    return doc


def packages(tree: Path) -> tuple[list[dict[str, Any]], str]:
    """Every package Syft finds under `tree` (CycloneDX components with a package URL) and Syft's version."""
    path, version = scanner(SYFT)
    doc = _asked("the SBOM scanner", [path, "scan", f"dir:{tree}", "-q", "-o", "cyclonedx-json"])
    return [c for c in doc.get("components") or [] if c.get("purl")], version


def findings(sbom: Path, db: Database) -> tuple[list[dict[str, str]], str]:
    """The known vulnerabilities of the components of this SBOM, and Trivy's version."""
    path, version = scanner(TRIVY)
    doc = _asked("the vulnerability scanner", [path, "sbom", "--cache-dir", str(db.root), "--skip-db-update", "--skip-java-db-update", "--offline-scan",
                                              "--skip-version-check", "--format", "json", "-q", str(sbom)])
    return sorted(({"id": v["VulnerabilityID"], "package": v["PkgName"], "version": v["InstalledVersion"], "severity": v.get("Severity") or "UNKNOWN",
                    "fixed_in": v.get("FixedVersion") or ""} for r in doc.get("Results") or [] for v in r.get("Vulnerabilities") or []),
                  key=lambda f: (f["id"], f["package"], f["version"])), version


def fetch(root: Path) -> None:
    for name in (SYFT, TRIVY):
        pin, path = _pin(name)
        if path.is_file() and bounded.sha256(path).hexdigest() == pin.binary_sha256:
            continue
        with urllib.request.urlopen(pin.url, timeout=120) as r:
            data = r.read(MAX_ARCHIVE)
        if bytes_digest(data) != "sha256:" + pin.archive_sha256:
            raise Unavailable(f"the download of {name} {pin.version} is not the pinned archive")
        with tarfile.open(fileobj=io.BytesIO(data)) as t:
            binary = t.extractfile(name)
            part = path.with_suffix(".part")
            path.parent.mkdir(parents=True, exist_ok=True)
            part.write_bytes(binary.read() if binary else b"")
        if bounded.sha256(part).hexdigest() != pin.binary_sha256:
            part.unlink()
            raise Unavailable(f"the binary in the archive of {name} {pin.version} is not the pinned one")
        part.chmod(0o755)
        os.replace(part, path)
    subprocess.run([scanner(TRIVY)[0], "image", "--download-db-only", "--cache-dir", str(root), "--db-repository", ",".join(DATABASE)],
                   check=True, timeout=1800)


def database_root() -> Path:
    return Path(os.environ.get("ASMH_VULN_DB") or tool_cache().parent / "vulnerabilities")


if __name__ == "__main__":
    fetch(database_root())
    print(json.dumps({"database": database(database_root()).updated_at}))
    sys.exit(0)
