"""One JSON document that decides something (a register, a signed record, a deployment file), read whole or refused by name.

Reading has three results and no fourth: the document, "it is not there", and "it is there but not usable" (it cannot be opened, it is
empty, it was cut off, it holds another kind of value). The last two are refusals that name the file, so a caller never takes a file it
could not read for one that says nothing, and a person sees which file to put right."""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from asmh.core.interfaces import AsmhError, ValidationError


def read(path: str | os.PathLike, what: str, *, shape: type = dict, refuse: type[AsmhError] = ValidationError) -> Any:
    """The JSON value in `path`, which must be a `shape`; otherwise `refuse` with `what` the file is, its path and what is wrong."""
    try:
        doc = json.loads(Path(path).read_bytes().decode("utf-8"))
    except FileNotFoundError:
        raise refuse(f"{what} {path} is not there") from None
    except OSError as e:
        raise refuse(f"{what} {path} is there but cannot be read ({type(e).__name__})") from None
    except (ValueError, RecursionError) as e:
        raise refuse(f"{what} {path} is empty, cut off or not JSON ({type(e).__name__})") from None
    if not isinstance(doc, shape):
        raise refuse(f"{what} {path} holds a {type(doc).__name__}, not a {shape.__name__}")
    return doc


__all__ = ["read"]
