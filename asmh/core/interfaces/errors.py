"""Typed error model (LLD-0.3). Each error maps to an RFC 9457 problem-details status. Raising never commits state."""
from __future__ import annotations

from typing import Any


class AsmhError(Exception):
    status: int = 500
    title: str = "Internal error"
    type_uri: str = "urn:asmh:problem:internal"

    def __init__(self, detail: str, **extensions: Any) -> None:
        super().__init__(detail)
        self.detail = detail
        self.extensions = extensions

    def problem(self) -> dict[str, Any]:
        """RFC 9457 problem details object."""
        body = {"type": self.type_uri, "title": self.title, "status": self.status, "detail": self.detail}
        for k, v in self.extensions.items():
            if k in body:
                raise ValueError(f"extension member {k!r} would overwrite a standard problem-details member")
            body[k] = v
        return body


class ValidationError(AsmhError):
    status, title, type_uri = 400, "Validation failed", "urn:asmh:problem:validation"


class PolicyDenied(AsmhError):
    status, title, type_uri = 403, "Policy denied", "urn:asmh:problem:policy-denied"


class NotFound(AsmhError):
    status, title, type_uri = 404, "Not found", "urn:asmh:problem:not-found"


class Conflict(AsmhError):
    """Stale version, stale binds digest or stale fencing token."""
    status, title, type_uri = 409, "Conflict", "urn:asmh:problem:conflict"


class PreconditionFailed(AsmhError):
    """A guard failed."""
    status, title, type_uri = 412, "Precondition failed", "urn:asmh:problem:precondition-failed"


class Unavailable(AsmhError):
    """A dependency is unavailable; the operation fails closed."""
    status, title, type_uri = 503, "Unavailable (fail closed)", "urn:asmh:problem:unavailable"


class Outage(Unavailable):
    """A service outside the plane did not answer usably (refused, 5xx, cut or not its own format): an infrastructure
    failure that is waited out. It says nothing about the subject of the operation, so nobody records it as a refusal or
    as a fault of the product."""
