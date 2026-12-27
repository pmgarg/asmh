"""Core interfaces shared by every module (LLD-0.1 'core interfaces'): typed errors (LLD-0.3), identifiers and
digests (LLD-0.2). This package imports nothing else from `asmh` (checked by the import contract)."""
from .errors import (AsmhError, ValidationError, PolicyDenied, NotFound, Conflict, PreconditionFailed,
                     Outage, Unavailable)
from .ids import PREFIXES, new_id, is_id, prefix_of
from .digests import canonical_json, record_digest, bytes_digest, is_digest, parse_json

# How an evaluation was graded (P0EV-01, owner decision 31): the assertions ran in a process the candidate cannot reach.
SEPARATE_GRADING = "SEPARATE_PROCESS/1"

__all__ = ["parse_json", "SEPARATE_GRADING", "AsmhError", "ValidationError", "PolicyDenied", "NotFound", "Conflict", "PreconditionFailed", "Outage", "Unavailable",
           "PREFIXES", "new_id", "is_id", "prefix_of", "canonical_json", "record_digest", "bytes_digest", "is_digest"]
