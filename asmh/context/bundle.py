"""Digest-addressed context bundle builder with data-class filtering (S1.8.1; FR-CX-01; LLD C12.1; AT-FR-CX-01).

`build_bundle` turns candidate items into one immutable bundle:

* every item carries its data class, its test tier (None, 1, 2 or 3) and whether it is protected-suite content;
* for every role except the verifier ("builder roles": builder, planner, research) the builder EXCLUDES tier 2 and
  tier 3 material, protected-suite content, the SECRET data class, any item whose text matches secret material
  (known credential formats, private keys, registered canaries), and every data class the routed model profile does
  not permit (`data_class_permissions`) or the gateway policy refuses; the verifier role still never gets SECRET or
  secret material;
* an excluded PINNED item (project rules, objective, acceptance criteria) makes the build fail: a run never starts
  with its objective silently missing;
* items are ordered as LLD C12.1 lists them (pinned rules and constraints first, then objective and criteria
  verbatim, requirements, contracts, code, defect reports and repair tickets, evidence summaries);
* the served bytes are canonical JSON of the manifest core plus the item texts, and the bundle digest is the
  SHA-256 of exactly those bytes, so the adapter's K1 start check (bytes digest == context_bundle.digest) verifies
  the whole content. `BundleStore` is content-addressed and refuses to change bytes under an existing ref.

Every exclusion is returned with its reason so the run can record what the worker did not see.
"""
from __future__ import annotations

import os
import re
import threading
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping, Sequence

from asmh.core.interfaces import Conflict, NotFound, ValidationError, bytes_digest, canonical_json, new_id
from asmh.schemas import k5

KIND_ORDER = ("PROJECT_RULES", "CONSTRAINTS", "OBJECTIVE", "ACCEPTANCE_CRITERIA", "REQUIREMENT", "INTERFACE_CONTRACT",
              "FILE_CONTRACT", "CODE_EXCERPT", "DEFECT_REPORT", "REPAIR_TICKET", "EVIDENCE_SUMMARY", "HANDOFF_SUMMARY",
              "RESEARCH_NOTE", "RUBRIC", "EPISODIC_SUMMARY", "WORKING_MEMORY", "REMINDER")
BUILDER_ROLES = frozenset({"builder", "planner", "research"})
PRE_SPEC_KINDS = frozenset({"DISCOVERY", "ELICITATION", "RESEARCH", "PLANNING"})

# Credential formats and key material (precision over recall: these never occur in ordinary code or prose).
SECRET_PATTERNS = (
    re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----"),
    re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}"),
    re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9]{32,}"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{60,}"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"),
)


@dataclass(frozen=True)
class CandidateItem:
    kind: str
    ref: str
    text: str
    data_class: str
    pinned: bool = False
    test_tier: int | None = None          # 1 visible to builders; 2 contract/acceptance (protected); 3 adversarial
    protected: bool = False               # content of the protected test store (C13), whatever its tier


@dataclass(frozen=True)
class Exclusion:
    ref: str
    kind: str
    reason: str


@dataclass(frozen=True)
class Bundle:
    manifest: Mapping[str, Any]
    blob: bytes
    excluded: tuple[Exclusion, ...] = field(default=())

    @property
    def digest(self) -> str:
        return self.manifest["digest"]

    @property
    def ref(self) -> str:
        return f"bundle/{self.digest}"


def contains_secret(text: str, canaries: Iterable[str] = ()) -> str | None:
    for c in canaries:
        if c and c in text:
            return "CANARY"
    for p in SECRET_PATTERNS:
        if p.search(text):
            return "SECRET_MATERIAL"
    return None


def exclusion_reason(item: CandidateItem, role: str, permitted: frozenset[str],
                     gateway_allows: Callable[[str], bool], canaries: Sequence[str]) -> str | None:
    if item.kind not in KIND_ORDER:
        return f"UNKNOWN_KIND:{item.kind}"
    if item.data_class == "SECRET":
        return "DATA_CLASS_SECRET"
    hit = contains_secret(item.text, canaries)
    if hit:
        return hit
    if role in BUILDER_ROLES:
        if item.protected:
            return "PROTECTED_SUITE_CONTENT"
        if item.test_tier is not None and item.test_tier >= 2:
            return f"TEST_TIER_{item.test_tier}"
    if item.data_class not in permitted:
        return f"DATA_CLASS_NOT_PERMITTED_FOR_MODEL:{item.data_class}"
    if not gateway_allows(item.data_class):
        return f"DATA_CLASS_REFUSED_BY_GATEWAY:{item.data_class}"
    return None


_MODEL_KEYS = ("provider", "model_id", "model_version")


def build_bundle(*, role: str, task_kind: str, model: Mapping[str, str], model_profile: Mapping[str, Any],
                 items: Sequence[CandidateItem], gateway_allows: Callable[[str], bool] = lambda dc: False,
                 canaries: Sequence[str] = (), bundle_id: str | None = None) -> Bundle:
    """Build and seal a bundle. `gateway_allows(data_class)` is the model gateway's per-data-class policy for the
    routed provider (C19.3, workstream B); the default refuses everything, so a caller must supply it."""
    if (model_profile.get("provider"), model_profile.get("model_id"), model_profile.get("model_version")) != \
            (model.get("provider"), model.get("model_id"), model.get("model_version")):
        raise ValidationError(f"model profile {[model_profile.get(k) for k in _MODEL_KEYS]} does not describe the routed model "
                              f"{[model.get(k) for k in _MODEL_KEYS]}")
    permitted = frozenset(model_profile.get("data_class_permissions") or ())
    kept: list[CandidateItem] = []
    excluded: list[Exclusion] = []
    seen: set[str] = set()
    for it in items:
        if it.ref in seen:
            raise ValidationError(f"duplicate context item ref {it.ref}")
        seen.add(it.ref)
        reason = exclusion_reason(it, role, permitted, gateway_allows, canaries)
        if reason is None:
            kept.append(it)
            continue
        if it.pinned:
            raise ValidationError(f"pinned context item {it.ref} ({it.kind}) cannot be included: {reason}",
                                  ref=it.ref, reason=reason)
        excluded.append(Exclusion(it.ref, it.kind, reason))
    if not kept:
        raise ValidationError("context bundle would be empty")
    kept.sort(key=lambda i: (not i.pinned, KIND_ORDER.index(i.kind)))
    entries = [{"kind": i.kind, "ref": i.ref, "digest": bytes_digest(i.text.encode()), "bytes": len(i.text.encode()),
                "pinned": i.pinned, "data_class": i.data_class} for i in kept]
    core = {"bundle_id": bundle_id or new_id("art"), "role": role, "task_kind": task_kind, "model": dict(model),
            "data_classes": sorted({i.data_class for i in kept}), "items": entries}
    blob = canonical_json({"manifest": core, "contents": {i.ref: i.text for i in kept}})
    manifest = {**core, "digest": bytes_digest(blob)}
    issues = k5().issues("runtime/context-bundle.schema.json", manifest)
    if issues:
        raise ValidationError("context bundle manifest fails its schema", issues=[x.as_dict() for x in issues])
    return Bundle(manifest, blob, tuple(excluded))


class BundleStore:
    """Content-addressed, immutable bundle bytes; `resolve` is the K1 `bundle_resolver`.

    With `directory` (cp22 F-runtime-05) every bundle is also kept on disk, one file per digest (plus its ref), so a
    RUN checkpoint that names its bundle by digest can still be restarted from after a control-plane process
    restart. A file whose bytes no longer match its digest is never served (fail closed)."""

    def __init__(self, directory: Any = None):
        self._lock = threading.Lock()
        self._blobs: dict[str, bytes] = {}
        self._dir = None
        if directory is not None:
            from pathlib import Path
            self._dir = Path(directory)
            self._dir.mkdir(parents=True, exist_ok=True)
            os.chmod(self._dir, 0o700)

    @staticmethod
    def _name(digest: str) -> str:
        if not isinstance(digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
            raise ValidationError(f"not a bundle digest: {digest!r}")
        return digest.split(":", 1)[1]

    def _write(self, ref: str, digest: str, blob: bytes) -> None:
        name = self._name(digest)
        for path, data in ((self._dir / name, blob), (self._dir / f"{name}.ref", ref.encode())):
            if path.exists() and path.read_bytes() == data:
                continue
            tmp = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, path)

    def _load(self, digest: str) -> tuple[str, bytes] | None:
        """(ref, bytes) of a stored bundle file whose bytes match `digest`, else None."""
        if self._dir is None:
            return None
        try:
            name = self._name(digest)
        except ValidationError:
            return None
        blob_path, ref_path = self._dir / name, self._dir / f"{name}.ref"
        if not blob_path.is_file() or not ref_path.is_file():
            return None
        blob = blob_path.read_bytes()
        if bytes_digest(blob) != digest:
            return None
        return ref_path.read_text(), blob

    def put(self, bundle: Bundle) -> str:
        if bytes_digest(bundle.blob) != bundle.digest:
            raise ValidationError("bundle bytes do not match the manifest digest")
        with self._lock:
            prior = self._blobs.get(bundle.ref)
            if prior is not None and prior != bundle.blob:
                raise Conflict("bundle ref already holds different bytes")
            if self._dir is not None:
                self._write(bundle.ref, bundle.digest, bundle.blob)
            self._blobs[bundle.ref] = bundle.blob
        return bundle.ref

    def find(self, digest: str) -> str | None:
        """The ref of a stored bundle with these bytes (a RESTART run starts from its checkpoint's bundle), or None."""
        with self._lock:
            for ref, blob in self._blobs.items():
                if bytes_digest(blob) == digest:
                    return ref
            hit = self._load(digest)
            if hit is None:
                return None
            ref, blob = hit
            if self._blobs.get(ref, blob) != blob:
                return None
            self._blobs[ref] = blob
            return ref

    def resolve(self, ref: str) -> bytes:
        with self._lock:
            blob = self._blobs.get(ref)
            if blob is None and self._dir is not None:
                digest = ref.split("/", 1)[1] if ref.startswith("bundle/") else None
                hit = self._load(digest) if digest else None
                if hit is None:                        # a ref not derived from its digest: look it up by ref file
                    for rp in sorted(self._dir.glob("*.ref")):
                        if rp.read_text() == ref:
                            hit = self._load("sha256:" + rp.name[:-4])
                            break
                if hit is not None and hit[0] == ref:
                    blob = self._blobs[ref] = hit[1]
        if blob is None:
            raise NotFound(f"no context bundle {ref}")
        return blob
