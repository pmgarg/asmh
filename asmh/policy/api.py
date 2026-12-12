"""Public interface of C04 (LLD-C04).

S1.4.1: policy enforcement point, OPA decision point client, decision pipeline with deny floor and decision log.
S1.4.2: signed, versioned policy bundle registry with embedded tests and decision examples.
Implementation status is tracked per story in governance/implementation-ledger.json.
"""
from asmh.policy.bundle import (REQUIRED_PACKAGES, BundleRefused, LoadedBundle, PolicyBundleRegistry,  # noqa: F401
                                PolicyTrust, SignerEntry, bundle_digest, read_bundle_files, sign_bundle)
from asmh.policy.engine import PolicyEngine, redact, worst_of  # noqa: F401
from asmh.policy.floor import deny_floor  # noqa: F401
from asmh.policy.pdp import OpaServer, PdpError  # noqa: F401
from asmh.policy.pep import ApprovalRequired, Deferred, PolicyEnforcementPoint  # noqa: F401
from pathlib import Path as _Path

BASE_BUNDLE = _Path(__file__).resolve().parent / "bundles" / "base"

__all__ = ["REQUIRED_PACKAGES", "BundleRefused", "LoadedBundle", "PolicyBundleRegistry", "PolicyTrust", "SignerEntry",
           "bundle_digest", "read_bundle_files", "sign_bundle", "PolicyEngine", "redact", "worst_of", "deny_floor",
           "OpaServer", "PdpError", "ApprovalRequired", "Deferred", "PolicyEnforcementPoint", "BASE_BUNDLE"]
