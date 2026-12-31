"""The pinned scanners of a release. In the build service Syft writes the SBOM and Trivy compares it with a vulnerability database. In the
verification controller Ruff, Biome and ShellCheck read the code and Trivy looks for secrets (asmh.release.code_scan).

Each is pinned as the tools of the policy path are (asmh.security: release version and SHA-256 of the exact binary, per platform) and used
only when its digest matches at that moment. They are published as archives, so both digests are pinned: the archive's, checked before it is
opened, and the binary's, checked at every use. The vulnerability database has no pin, because it changes every few hours: its own date and
its digest go into the signed report, and a report over an old one refuses the deployment (trust policy v3, 24 hours).

  python -m asmh.release.scanners [tools] [image] [database]
        fetches what is missing and today's database (needs the network; the build service does not). Without a word all three; under several users
        each fetches what is its own (tools/setup_zones.py release-accounts)"""
from __future__ import annotations

import argparse
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

from asmh.core.api import Unavailable, bounded, bytes_digest, utc_of
from asmh.release import database_route
from asmh.security.api import host_platform, tool_cache

SYFT, TRIVY, RUFF, BIOME, SHELLCHECK = "syft", "trivy", "ruff", "biome", "shellcheck"
TOOLS = (SYFT, TRIVY, RUFF, BIOME, SHELLCHECK)
DATABASE = ("mirror.gcr.io/aquasec/trivy-db:2", "ghcr.io/aquasecurity/trivy-db:2")
# the scanner of the running product, an image: its digest names all of it
ZAP = "zaproxy/zap-stable@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c"
MAX_ARCHIVE = 512 << 20
TIMEOUT_S = 300


@dataclass(frozen=True)
class PinnedScanner:
    version: str
    url: str
    archive_sha256: str
    binary_sha256: str
    member: str | None = None                  # of the archive; None: named as the tool


_SYFT = "https://github.com/anchore/syft/releases/download/v1.58.0/syft_1.58.0_"
_TRIVY = "https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_"
_WHEELS, _NPM = "https://files.pythonhosted.org/packages/", "https://registry.npmjs.org/@biomejs/"
# the wheel carries the binary of the project's own release v0.12.0, byte for byte (compared on 28 December 2026)
_SHELLCHECK_MEMBER = "shellcheck_py-0.12.0.1.data/scripts/shellcheck"
PINS: dict[str, dict[str, PinnedScanner]] = {
    "linux-amd64": {
        SYFT: PinnedScanner("1.58.0", _SYFT + "linux_amd64.tar.gz", "8bf6b1b9f1cd0b9eaca595f8f4b45f5d2815850a5b0f78d31fac0023772d24e8",
                            "13015b73402eaea5fb8eb3d681b8f7e687a1eb430d9a29e98cdb53c5d47affbc"),
        TRIVY: PinnedScanner("0.77.0", _TRIVY + "Linux-64bit.tar.gz", "c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6",
                             "ced1c210b96d6c27142c6d08b2abcd5a818cc3248c9d98deb23e8f93ed39ac37"),
        RUFF: PinnedScanner("0.17.8", _WHEELS + "7e/b2/8c90754ea9ee2adb2b91b2fcf9f38f5e2ca85b8f71c9dbc41f0c01c2fccb/ruff-0.17.8-py3-none-manylinux2014_x86_64.manylinux_2_17_x86_64.whl", "c7bd5ecaa7d7546b337e0219be60a935b1bb9ef390fa337c7879b691bc022824",
                            "fb2f2e382a5a9d4fa90bd76e9f7170a035f36a7ca69e2c63c6f1b137196d423b", "ruff-0.17.8.data/scripts/ruff"),
        BIOME: PinnedScanner("2.6.12", _NPM + "cli-linux-x64/-/cli-linux-x64-2.6.12.tgz", "d47b4ed592bfe7d95fb3d45c92d22b773f44bddc6ff842ec7eefeb086cd10818",
                             "d28f1c467655b1e1dd0a90e3459d6f954c50a9e9f463838042fd82ddb2dee400", "package/biome"),
        SHELLCHECK: PinnedScanner("0.12.0", _WHEELS + "6b/8d/0c0c76099befb65cc242dd437d7cc35f6ce0de48b9503623b1472f96eb27/shellcheck_py-0.12.0.1-py2.py3-none-manylinux1_x86_64.manylinux2014_x86_64.manylinux_2_17_x86_64.manylinux_2_5_x86_64.whl", "31ffd1104e3855bcb4801325d499bc132128830dd45d32cb867885123b9aa0ef",
                                  "2e1c33d3178d2638978618a20bdb9d0dc099899d2570d91a6f5cc37224aece46", _SHELLCHECK_MEMBER)},
    "darwin-arm64": {
        SYFT: PinnedScanner("1.58.0", _SYFT + "darwin_arm64.tar.gz", "24818be31c9473ad791e80802412e0942da8a2747facb53432b0c3053a699053",
                            "d7b824a5dcd4eba120de94fa025c1322c128a3e39882562295d89ab946cc44a4"),
        TRIVY: PinnedScanner("0.77.0", _TRIVY + "macOS-ARM64.tar.gz", "83a0ed9b360e31c07b9bdfed3dadea01136f83fbe3b7f6f57112b2aa033783c5",
                             "eb265d494ade6a6a90dbd0af98b3443e4c8787bd3e2b6f2c7863d73b253a84b2"),
        RUFF: PinnedScanner("0.17.8", _WHEELS + "fa/f0/e498d2182839a4dbc3559c74d4b962500bb6475382ae0e9a7c716b2aa689/ruff-0.17.8-py3-none-macosx_11_0_arm64.whl", "c868910abb6414d441e2fd2107c26ab535f54989c9801db3779b15a4a35f92df",
                            "9c6dfc86821b93b43a4f98f0280b250127d2b490350a6d628139acdbb9c8ff35", "ruff-0.17.8.data/scripts/ruff"),
        BIOME: PinnedScanner("2.6.12", _NPM + "cli-darwin-arm64/-/cli-darwin-arm64-2.6.12.tgz", "0dc29a19d487997a8f7e89a16e68068713a15d4b0912b42024ae491cae13617e",
                             "5cbf5433d99a00f836d6082067acd1d39a973a12fb726617e4e28756ad0d93ff", "package/biome"),
        SHELLCHECK: PinnedScanner("0.12.0", _WHEELS + "3a/43/1005f286d35452e5dbfd31f36fb9584541f449955340b06872950cc47b21/shellcheck_py-0.12.0.1-py2.py3-none-macosx_11_0_arm64.whl", "f0c890c1a63ac690b570c3e84c8e9f4d37cf82dd0e8166c81ffd99287f9486c7",
                                  "ef0bab89fa35e41211ebbca73777ccfec91031cd117dab0b3749d0bef922d034", _SHELLCHECK_MEMBER)},
    "darwin-amd64": {
        SYFT: PinnedScanner("1.58.0", _SYFT + "darwin_amd64.tar.gz", "2c9a9b71cc4437e3cf32a4f1ff05867cb4afc8a8f7fa93ee1dc4dcd6de632cc4",
                            "c43346417153b2b3827463dc2a61f65a83f88b1d49ed44dcd0da1fefa943440b"),
        TRIVY: PinnedScanner("0.77.0", _TRIVY + "macOS-64bit.tar.gz", "80418b41b3371b2013a28d438f6051e0d430ba6619a71efb4bcb423b367fdfd7",
                             "69e43765711ff4137e41b06c504a0883c13d526ffe49e05dcd07e04a13acf0a9"),
        RUFF: PinnedScanner("0.17.8", _WHEELS + "b7/83/dc09cabe6994b22747a7e67063c1e169fe02a65497eeec8fa428e1d21038/ruff-0.17.8-py3-none-macosx_10_12_x86_64.whl", "2d0b10cb54b8b27767f1d1e4380be7073e35782706b8558b647f06d81769182b",
                            "c66c1ade6186d07c5ea397c52f31c9f076ae5c19de4ab309207a7d9261aa6111", "ruff-0.17.8.data/scripts/ruff"),
        BIOME: PinnedScanner("2.6.12", _NPM + "cli-darwin-x64/-/cli-darwin-x64-2.6.12.tgz", "988ad1e9933fdda5094274349a86743640b3893f205aee4732242727fe661f89",
                             "1212a6891e8437f231862df52036447e2e91315cfa2adc8e6f8905205bdd7c5d", "package/biome"),
        SHELLCHECK: PinnedScanner("0.12.0", _WHEELS + "b6/33/75943c04acf30992ac4625504c1b418298b10fbcf8db2a96ac8156b00403/shellcheck_py-0.12.0.1-py2.py3-none-macosx_10_13_x86_64.whl", "ba81508debf530849fbfdf0abb97490ca42a5a88b4bb46372dd38f1079096be5",
                                  "9db3d4aed426b000700145de91045c77ec277696074f83a7489709c8397d0c4b", _SHELLCHECK_MEMBER)}}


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


def asked(what: str, cmd: list[str], *, shape: type = dict, accepted: tuple[int, ...] = (0,)) -> Any:
    """The JSON answer of a scanner that has no network and none of this process's environment. `accepted`: the exit codes of an answer."""
    env = {"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "SYFT_CHECK_FOR_APP_UPDATE": "false"}
    try:
        r = bounded.run(cmd, timeout=TIMEOUT_S, env=env)
        doc = json.loads(r.stdout) if r.returncode in accepted else None
    except (OSError, ValueError, subprocess.TimeoutExpired) as e:
        raise Unavailable(f"{what} gave no answer: {type(e).__name__}") from None
    if not isinstance(doc, shape):
        raise Unavailable(f"{what} failed ({r.returncode}): {r.stderr.decode(errors='replace')[-400:]}")
    return doc


def packages(tree: Path) -> tuple[list[dict[str, Any]], str]:
    """Every package Syft finds under `tree` (CycloneDX components with a package URL) and Syft's version."""
    path, version = scanner(SYFT)
    doc = asked("the SBOM scanner", [path, "scan", f"dir:{tree}", "-q", "-o", "cyclonedx-json"])
    return [c for c in doc.get("components") or [] if c.get("purl")], version


def findings(sbom: Path, db: Database) -> tuple[list[dict[str, str]], str]:
    """The known vulnerabilities of the components of this SBOM, and Trivy's version."""
    path, version = scanner(TRIVY)
    doc = asked("the vulnerability scanner", [path, "sbom", "--cache-dir", str(db.root), "--skip-db-update", "--skip-java-db-update", "--offline-scan",
                                             "--skip-version-check", "--format", "json", "-q", str(sbom)])
    return sorted(({"id": v["VulnerabilityID"], "package": v["PkgName"], "version": v["InstalledVersion"], "severity": v.get("Severity") or "UNKNOWN",
                    "fixed_in": v.get("FixedVersion") or ""} for r in doc.get("Results") or [] for v in r.get("Vulnerabilities") or []),
                  key=lambda f: (f["id"], f["package"], f["version"])), version


def _member(archive: bytes, name: str) -> bytes:
    if zipfile.is_zipfile(io.BytesIO(archive)):
        with zipfile.ZipFile(io.BytesIO(archive)) as z:
            return z.read(name)
    with tarfile.open(fileobj=io.BytesIO(archive)) as t:
        f = t.extractfile(name)
        return f.read() if f else b""


def fetch(root: Path, parts: Sequence[str] = ("tools", "image", "database")) -> None:
    for name in TOOLS if "tools" in parts else ():
        pin, path = _pin(name)
        if path.is_file() and bounded.sha256(path).hexdigest() == pin.binary_sha256:
            continue
        with urllib.request.urlopen(pin.url, timeout=120) as r:
            data = r.read(MAX_ARCHIVE)
        if bytes_digest(data) != "sha256:" + pin.archive_sha256:
            raise Unavailable(f"the download of {name} {pin.version} is not the pinned archive")
        part = path.with_suffix(".part")
        path.parent.mkdir(parents=True, exist_ok=True)
        part.write_bytes(_member(data, pin.member or name))
        if bounded.sha256(part).hexdigest() != pin.binary_sha256:
            part.unlink()
            raise Unavailable(f"the binary in the archive of {name} {pin.version} is not the pinned one")
        part.chmod(0o755)
        os.replace(part, path)
    if "image" in parts:
        subprocess.run(["docker", "pull", "-q", ZAP], check=True, timeout=1800, stdout=subprocess.DEVNULL)
    if "database" in parts:
        _newest_database(Path(root))


def _newest_database(root: Path) -> None:
    """Trivy leaves a database that it has in place until that is a day old, and a report on it would be refused soon after: the newest one is fetched
    into a directory of its own and then takes the place. Its date comes last, so what a scan reads meanwhile is never called newer than it is."""
    root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="new-", dir=root) as new:
        subprocess.run([scanner(TRIVY)[0], "image", "--download-db-only", "--cache-dir", new, "--db-repository", ",".join(DATABASE)],
                       check=True, timeout=1800, env=database_route.fetching_env(os.environ))
        got = database(Path(new))
        try:
            if utc_of(database(root).updated_at) > utc_of(got.updated_at):
                return                                                           # a registry that is behind takes nothing back
        except Unavailable:
            pass
        (root / "db").mkdir(exist_ok=True)
        for name in ("trivy.db", "metadata.json"):
            os.replace(Path(new) / "db" / name, root / "db" / name)


def database_root() -> Path:
    return Path(os.environ.get("ASMH_VULN_DB") or tool_cache().parent / "vulnerabilities")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="fetches the pinned scanners, the image of the attack and today's vulnerability database")
    ap.add_argument("parts", nargs="*", choices=("tools", "image", "database"))
    wanted = ap.parse_args().parts or ("tools", "image", "database")
    fetch(database_root(), wanted)
    print(json.dumps({"fetched": list(wanted), **({"database": database(database_root()).updated_at} if "database" in wanted else {})}))
    sys.exit(0)
