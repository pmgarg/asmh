"""pytest plugin (``-p product_vm_everywhere``): every product session of the tests runs in a microVM session of
asmh.verify.product_vm instead of on this machine's Docker engine, so the ordinary product tests prove the microVM too.

ASMH_PRODUCT_VM_TESTS=firecracker: the real engine (needs /dev/kvm, $ASMH_BENCH_ARTEFACTS and $ASMH_PRODUCT_VM_ROOTFS; the KVM
workflow). ASMH_PRODUCT_VM_TESTS=stand-in: the same code without KVM (product_vm_stand_in.py); no isolation evidence."""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

from asmh.verify import product_vm as PV
from asmh.verify.api import PRODUCT_SESSION_IMAGES

OPENED: list[str] = []


def _present(image: str) -> bool:
    return subprocess.run(["docker", "image", "inspect", image], capture_output=True).returncode == 0


def engine() -> PV.MicrovmEngine:
    from tests.dev.product_vm_stand_in import StandInEngine
    images = tuple(i for i in PRODUCT_SESSION_IMAGES if _present(i))
    kind = {"firecracker": PV.MicrovmEngine, "stand-in": StandInEngine}[os.environ["ASMH_PRODUCT_VM_TESTS"]]
    return kind(Path(os.environ["ASMH_BENCH_ARTEFACTS"]), Path(os.environ[PV.ROOTFS_ENV]), images)


def pytest_configure(config):
    made = engine()
    PV.HostEngine.identity = lambda self: made.identity()

    def open_in_vm(self, images=()):
        session = made.open(images)
        OPENED.append(session.facts()["identity"])
        return session
    PV.HostEngine.open = open_in_vm


def pytest_terminal_summary(terminalreporter):
    terminalreporter.write_line(f"product microVM sessions opened: {len(OPENED)}")
