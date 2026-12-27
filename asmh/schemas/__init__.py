"""K5 - JSON Schemas (normative, verbatim from the baseline) and generated Pydantic models.

Other modules may import anything under `asmh.schemas` (LLD-0.1). The JSON Schemas are authoritative; the generated
models in `asmh.schemas.models` are typed views and do not replace schema validation.
"""
from asmh.schemas.registry import SchemaIssue, SchemaSet, k5, load_k5_files, validator_for

__all__ = ["SchemaIssue", "SchemaSet", "k5", "load_k5_files", "validator_for"]
