"""Schema key -> generated Pydantic root model (S0.1.2). Typed views only; K5 JSON Schema validation stays
authoritative (asmh.schemas.k5())."""
from __future__ import annotations

import importlib
import re

from pydantic import BaseModel

from asmh.schemas.registry import k5


def _class_name(title: str) -> str:
    return "".join(w[:1].upper() + w[1:] for w in re.split(r"[^0-9A-Za-z]+", title) if w)


def model_for(key_or_id: str) -> type[BaseModel]:
    s = k5()
    key = s.key_for(key_or_id)
    module = "asmh.schemas.models." + key[: -len(".schema.json")].replace("-", "_").replace("/", ".") + "_schema"
    cls = getattr(importlib.import_module(module), _class_name(s.schema(key)["title"]))
    if not (isinstance(cls, type) and issubclass(cls, BaseModel)):
        raise TypeError(f"{module}: root model for {key} is not a Pydantic model")
    return cls
