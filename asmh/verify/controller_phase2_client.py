"""The control plane's side of asmh/verify/controller_phase2.py: stand-ins where the plane holds a C++ toolchain, a command runner and an ABI
analyzer when it runs candidates itself. They ask the verification controller's service and run nothing."""
from __future__ import annotations

import io
import tarfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from asmh.core.api import AsmhError, Outage, workdirs
from asmh.security.api import call_refusal
from asmh.verify.controller_client import VerificationService, packed
from asmh.verify.repository_commands import toolchain_of
from asmh.verify.service import ExecutorUnavailable


class RemoteToolchain:
    """The C++ toolchain by its identity only."""

    def __init__(self, service: VerificationService):
        self._service = service

    def identity(self) -> dict[str, Any]:
        try:
            return self._service.ask("native_identity")
        except AsmhError as e:
            raise ExecutorUnavailable(e.detail) from None


@dataclass(frozen=True)
class Deployed:
    """What the control plane has composed for a project and the service's verifier needs: the phase, the project's signed time calibrations
    (asmh.verify.performance_calibration, None: none composed) and the ports that place admitted files, ``install`` and ``source_archive``."""
    phase: int = 1
    calibrations: Any = None
    install: Callable[..., Any] | None = None
    source_archive: Callable[..., Any] | None = None

    def named(self) -> dict[str, Any]:
        return {"phase": self.phase, "installs": self.install is not None, **({} if self.calibrations is None else self.calibrations.handed())}

    def answer(self, question: Mapping[str, Any]) -> Any:
        """The files a question of the service asks for, or their refusal; None: nothing here places such files."""
        port = {"install": self.install, "source_archive": self.source_archive}.get(question["kind"])
        return None if port is None else handed_over(port, question)


def handed_over(place: Callable[..., Any], question: Mapping[str, Any]) -> dict[str, Any]:
    about = {k: v for k, v in question.items() if k not in ("state", "number", "kind", "admission_id")}
    with workdirs.held("handed") as d:
        root = Path(d) / "files"
        if question["kind"] == "install":          # the wheels themselves: the service holds them against the candidate's commit
            about |= {"declared": [tuple(e) for e in about.get("declared") or ()], "wheels": True}
        try:
            place(question["admission_id"], root, **about)
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w") as t:
                t.add(root, arcname=".", filter=_plain)
        except (Outage, OSError, ExecutorUnavailable) as e:
            return {"error": "ExecutorUnavailable", "detail": f"{type(e).__name__}: {e}"[:600]}
        except AsmhError as e:
            return {**call_refusal(e), "detail": f"{type(e).__name__}: {e.detail}"[:600]}
    return {"files": buf.getvalue()}


def _plain(member: tarfile.TarInfo) -> tarfile.TarInfo:
    member.uid = member.gid = member.mtime = 0
    member.uname = member.gname = ""
    return member


class RemoteCommandRunner:
    """asmh.verify.repository_commands.ExecutorCommandRunner for the repository ``repo_of()``, run in the service."""

    def __init__(self, service: VerificationService, repo_of: Callable[[], Any]):
        self._service, self._repo_of = service, repo_of

    def _named(self, kind: str) -> dict[str, Any]:
        try:
            return self._service.ask("repository_toolchain", kind=kind)
        except AsmhError as e:
            return {"toolchain": {"kind": kind, "unavailable": e.detail[:400]}, "content_id": None}

    def content_id(self, kind: str) -> str | None:
        return self._named(kind)["content_id"]

    def toolchain(self, argvs: Sequence[Sequence[str]], root: Path | str) -> dict[str, Any]:
        return self._named(toolchain_of(argvs, root))["toolchain"]

    def isolation_for(self, argvs: Sequence[Sequence[str]], root: Path | str) -> str:
        got = self.toolchain(argvs, root)
        if why := got.get("unavailable"):
            raise ExecutorUnavailable(why)
        return str(got.get("isolation") or "UNDECLARED")

    def run_all(self, argvs: Sequence[Sequence[str]], *, cwd: str, commit: str, timeout_s: int) -> list:
        """The service runs them on the files of ``commit`` as it froze them itself, not on ``cwd``."""
        return self._service.job("repository_commands", {"repository": packed(self._service, self._repo_of(), commit), "commit": commit,
                                                         "argvs": [list(a) for a in argvs], "timeout_s": timeout_s})

    def run(self, argv: Sequence[str], *, cwd: str, commit: str, timeout_s: int) -> Any:
        return self.run_all([argv], cwd=cwd, commit=commit, timeout_s=timeout_s)[0]


class RemoteAbi:
    """The ABI analyzer in the service, as asmh.sched.phase2_compat uses one."""

    def __init__(self, service: VerificationService):
        self._service = service

    def identity(self) -> str:
        try:
            return self._service.ask("abi_identity")
        except AsmhError as e:
            raise ExecutorUnavailable(e.detail) from None

    def qualify(self, at: str) -> dict[str, Any]:
        return self._service.job("abi_qualification", {"at": at})

    def change(self, repo: Path | str, old: str, new: str, old_manifest: Mapping, new_manifest: Mapping, *, interface_id: str, at: str) -> dict[str, Any]:
        return self._service.job("library_change", {
            "repository": packed(self._service, repo, new, old), "old": old, "new": new, "old_manifest": old_manifest, "new_manifest": new_manifest,
            "interface_id": interface_id, "at": at})


__all__ = ["Deployed", "RemoteAbi", "RemoteCommandRunner", "RemoteToolchain", "handed_over"]
