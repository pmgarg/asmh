"""Context strategies: continue, compact, reset; context guard; handoff template (S1.8.2; FR-CX-02; LLD C12.2;
P04 §2.3.2, §3.1, App K.4; P26 R7 and the reactive-overflow amendment A-P26-1; A-P04-1).

* `select_strategy(config, model_id, task_kind)`: the strategy comes from configuration (`context.strategy`, an
  optimisable key): a name, or `{default, per_model, per_task_kind}`; per-model wins over per-task-kind over default.
  The chosen strategy is returned as a record to be stored on the run (AT-FR-CX-02).
* `ContextGuard`: measures pressure from the PROVIDER-REPORTED prompt tokens of the previous call; a local estimate
  is used only when no provider count exists (A-P04-1). Crossing a staged threshold (default 70, 80, 90, 99 % of the
  window) asks for a compaction stage; a provider context-overflow error forces a full compaction (A-P26-1).
* `compact(...)`: deterministic. Pinned and verbatim items (instructions, spec, acceptance criteria, recent human
  messages) are kept as they are; older tool observations collapse to one line each; a full compaction archives the
  uncompacted history under the workspace (`.asmh/history/<n>.jsonl`) and records the artifacts touched. A
  summariser may be supplied for the dropped middle; without one nothing is invented.
* `handoff_summary(...)`: the fixed reset template (P04 App K.4), filled from structured state only.
Output offloading above the cap is done by the shim (`asmh.adapters.shim`), which writes `.asmh/outputs/<n>.txt`
and shows a 500-character preview.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from asmh.context.optional_strategies import settings as optional_settings
from asmh.core.api import RUNTIME_PHASE
from asmh.core.interfaces import ValidationError, record_digest

STRATEGIES = ("continue", "compact", "reset")
DEFAULT_THRESHOLDS = (0.70, 0.80, 0.90, 0.99)
CHARS_PER_TOKEN = 4
COLLAPSED = "[observation collapsed: "     # a collapsed result is not collapsed again: that would cut its first line
KEEP_RECENT_OBSERVATIONS = 5


def select_strategy(config: Mapping[str, Any], *, model_id: str, task_kind: str, phase: int = RUNTIME_PHASE) -> dict[str, Any]:
    """`phase`: the deployed phase; the optional strategies (FR-CX-04) are refused below phase 5. One that is on is in the record and its digest."""
    raw = config.get("context.strategy", "continue")
    if isinstance(raw, str):
        name, source = raw, "default"
    elif isinstance(raw, Mapping):
        if model_id in (raw.get("per_model") or {}):
            name, source = raw["per_model"][model_id], f"per_model:{model_id}"
        elif task_kind in (raw.get("per_task_kind") or {}):
            name, source = raw["per_task_kind"][task_kind], f"per_task_kind:{task_kind}"
        else:
            name, source = raw.get("default", "continue"), "default"
    else:
        raise ValidationError("context.strategy must be a name or a mapping")
    if name not in STRATEGIES:
        raise ValidationError(f"unknown context strategy {name!r}")
    thresholds = tuple(config.get("context.compaction_thresholds", DEFAULT_THRESHOLDS))
    if list(thresholds) != sorted(thresholds) or not all(0 < t <= 1 for t in thresholds):
        raise ValidationError("context.compaction_thresholds must be increasing fractions in (0, 1]")
    rec = {"strategy": name, "source": source, "thresholds": list(thresholds),
           "output_cap_tokens": int(config.get("context.output_cap_tokens", 2000))}
    if optional := optional_settings(config, guard=config.get("context.guard") is True, phase=phase):
        rec["optional"] = optional
    rec["digest"] = record_digest(rec)
    return rec


@dataclass
class ContextGuard:
    window_tokens: int
    thresholds: Sequence[float] = DEFAULT_THRESHOLDS
    _stage: int = 0
    last_source: str = "none"
    last_tokens: int = 0

    def observe(self, *, provider_prompt_tokens: int | None, local_estimate_tokens: int | None = None,
                overflow_error: bool = False) -> int | None:
        """Return the compaction stage to run now (1..len(thresholds); len+1 = full after overflow), or None."""
        if overflow_error:
            self.last_source = "provider_overflow"
            self._stage = len(self.thresholds)
            return len(self.thresholds) + 1
        if provider_prompt_tokens is not None:
            tokens, self.last_source = provider_prompt_tokens, "provider"
        elif local_estimate_tokens is not None:
            tokens, self.last_source = local_estimate_tokens, "local_estimate"
        else:
            return None
        self.last_tokens = tokens
        stage = sum(1 for t in self.thresholds if tokens >= t * self.window_tokens)
        if stage > self._stage:
            self._stage = stage
            return stage
        return None

    def reset(self) -> None:
        self._stage = 0


@dataclass(frozen=True)
class Message:
    role: str                    # system | user | assistant | tool
    text: str
    verbatim: bool = False       # instructions, spec, acceptance criteria: never compacted
    touched: tuple[str, ...] = field(default=())   # artifacts a tool call touched


@dataclass(frozen=True)
class Compaction:
    messages: tuple[Message, ...]
    archived_to: str | None
    artifacts_touched: tuple[str, ...]
    before_chars: int
    after_chars: int


def compact(history: Sequence[Message], *, stage: int, full_stage: int, workspace: Path | None = None,
            archive_n: int = 1, keep_recent_human: int = 2,
            summariser: Callable[[Sequence[Message]], str] | None = None) -> Compaction:
    """Stages below `full_stage` collapse older tool observations; the full stage also drops the unpinned middle
    (optionally replaced by a summary) and archives the uncompacted history."""
    before = sum(len(m.text) for m in history)
    human_idx = [i for i, m in enumerate(history) if m.role == "user"][-keep_recent_human:]
    tool_idx = [i for i, m in enumerate(history) if m.role == "tool"]
    recent_tools = set(tool_idx[-KEEP_RECENT_OBSERVATIONS:])
    touched = tuple(sorted({a for m in history for a in m.touched}))
    recent_from = min(recent_tools) if recent_tools else len(history)
    out: list[Message] = []
    dropped: list[Message] = []
    full = stage >= full_stage
    for i, m in enumerate(history):
        if m.verbatim or i in human_idx or m.role == "system" or i >= recent_from or not full and m.text.startswith(COLLAPSED):
            out.append(m)                                  # kept as is
        elif full:
            dropped.append(m)                              # older unpinned turns leave the context
        elif m.role == "tool":
            first = m.text.strip().splitlines()[0][:120] if m.text.strip() else ""
            out.append(Message("tool", f"{COLLAPSED}{len(m.text)} chars; first line: {first}]"))
        else:
            out.append(m)
    archived = None
    if full:
        if workspace is not None:
            rel = f".asmh/history/{archive_n}.jsonl"
            p = workspace / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("".join(json.dumps({"role": m.role, "text": m.text, "verbatim": m.verbatim}) + "\n"
                                 for m in history), encoding="utf-8")
            archived = rel
        if dropped:
            note = summariser(dropped) if summariser else ""
            marker = (f"[context compacted: {len(dropped)} earlier messages removed"
                      + (f"; full history in {archived}" if archived else "") + "]")
            insert_at = next((k for k, m in enumerate(out) if not (m.role == "system" or m.verbatim)), len(out))
            out.insert(insert_at, Message("system", marker + ("\n" + note if note else "")))
    after = sum(len(m.text) for m in out)
    return Compaction(tuple(out), archived, touched, before, after)


HANDOFF_TEMPLATE = """# Handoff (context reset)
## Objective
{objective}
## Acceptance criteria
{criteria}
## Active constraints
{constraints}
## Done so far
{done}
## Files and artifacts touched
{touched}
## Open problems
{open}
## Next step
{next}
"""


def handoff_summary(*, objective: str, criteria: Sequence[str], constraints: Sequence[str], done: Sequence[str],
                    touched: Sequence[str], open_problems: Sequence[str], next_step: str) -> str:
    """Fixed reset template filled from structured state (no model call)."""
    def bullets(xs: Sequence[str]) -> str:
        return "\n".join(f"- {x}" for x in xs) if xs else "- none"
    if not objective.strip() or not criteria:
        raise ValidationError("a handoff needs the objective and the acceptance criteria verbatim")
    return HANDOFF_TEMPLATE.format(objective=objective.strip(), criteria=bullets(criteria),
                                   constraints=bullets(constraints), done=bullets(done), touched=bullets(touched),
                                   open=bullets(open_problems), next=next_step.strip() or "decide from the above")


def estimate_tokens(messages: Sequence[Message]) -> int:
    return sum(len(m.text) for m in messages) // CHARS_PER_TOKEN + 1
