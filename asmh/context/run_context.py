"""The context strategy of ONE run, applied to its model requests (S1.8.2; FR-CX-02 with A-P04-1 and A-P26-1; LLD C12.2; owner
decision 22, the corrective story "wire the context guard into agent runs").

`RunContext.request(messages)` gets the messages the runtime is about to send (Anthropic Messages form, the whole session) and answers
what stands for the oldest of them: ``{"from": n, "message": m}`` means send ``[m, *messages[n:]]``, ``{}`` means send them as they are.

* The pressure is the PROVIDER's count of the last answered request (`answered`), an estimate only while there is none. A provider's
  refusal for the length of the request (`overflow`) forces the full stage.
* Only with `"guard": True` in the strategy's record (the setting `context.guard`): the owner deferred the guard, so it is off (CR-0102).
* `continue`: nothing is replaced. `compact`: staged, `asmh.context.strategy.compact`. `reset`: at the first threshold the session
  starts again from the handoff template. Both archive the whole uncompacted history and the files touched first (`.asmh/history/<n>.jsonl`).
* The task (the first message: instructions, objective, criteria, constraints) is kept byte for byte, first in the new message; the
  repository's own context files the run was shown (asmh.context.repository_files) are kept word for word after it.
* A compaction that would not make the request shorter is not made: what is too long then is the task itself, or the newest results.
* What was sent once is never edited in place: everything up to the compaction becomes one message, and the conversation only grows after
  it. The provider binds a model's thinking to the exact messages before it, and it caches the same prefix; an edited or a kept older
  turn would break both.
* A history that cannot be archived ends the run (`ArchiveFailed`): what is left out of the context must be readable somewhere.

Deterministic and without a model call. The runtime owns the session; this object only remembers what it replaced."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from asmh.context.optional_strategies import dual_memory_bundle
from asmh.context.repository_files import MARK as REPOSITORY_FILE
from asmh.context.strategy import CHARS_PER_TOKEN, ContextGuard, Message, compact, handoff_summary
from asmh.core.interfaces import record_digest

ARCHIVE_DIR = ".asmh/history"
# how a provider's refusal, or the run's own gateway's, says that a request is too long
_TOO_LONG = ("prompt is too long", "exceed context limit", "exceeds the context window", "context window")
OVERFLOW_STOP = "model_context_window_exceeded"
_ARCHIVED = "[asmh: the full history so far is in "
OVERFLOWS = 2                     # refused lengths in a row that are answered with a compaction; the next ends the run
_LAST_STEPS, _LAST_COMMANDS = 5, 10
_REFUSED = "[asmh: policy"         # how the runtime begins the result of a call the policy did not let through (asmh.adapters.pi.runtime)
_REFUSALS = "[asmh: refused by policy so far; the same call is refused again:"
_REFUSAL_CHARS = 24_000            # about 6,000 tokens of refused calls
_LAST_NOTES, _NOTE_CHARS = 2, 4000  # what the run was told since its task: the newest ones, as the compaction keeps them (keep_recent_human)
ARGUMENT_CHARS = 2000            # of one argument of an earlier call, in the record: a written file is in the workspace, all of it in the archive


class ArchiveFailed(RuntimeError):
    """The uncompacted history could not be written, so nothing may leave the context."""


def is_overflow(call: Mapping[str, Any] | None) -> bool:
    """Whether a model call failed, or stopped, for the length of its request."""
    c = call or {}
    said = str(c.get("error_message") or "").lower()
    return c.get("stop_reason") == OVERFLOW_STOP or c.get("error") == "request_too_large" \
        or c.get("error") in ("invalid_request_error", "http_400") and any(x in said for x in _TOO_LONG) \
        or c.get("error") == "gateway_refused" and "request too large" in said


def _blocks(content: Any) -> list[dict]:
    return [{"type": "text", "text": content}] if isinstance(content, str) else [b for b in content or () if isinstance(b, dict)]


def _text(content: Any) -> str:
    return "\n".join(str(b.get("text") or "") for b in _blocks(content) if b.get("type") == "text")


def _unmarked(o: Any) -> Any:
    """Without cache markers, which move from request to request."""
    if isinstance(o, dict):
        return {k: _unmarked(v) for k, v in o.items() if k != "cache_control"}
    return [_unmarked(v) for v in o] if isinstance(o, list) else o


def _digest(messages: Sequence[Mapping[str, Any]]) -> str:
    """Of what the messages say: a text sent as a string or as one block (the form a cache marker needs) is the same."""
    return record_digest([{"role": m.get("role"), "content": _unmarked(_blocks(m.get("content")))} for m in messages])


def _tokens(messages: Sequence[Mapping[str, Any]]) -> int:
    return len(json.dumps(messages, ensure_ascii=False)) // CHARS_PER_TOKEN + 1


def _short(text: str, n: int = 200) -> str:
    return " ".join(text.split())[:n]


def _cut(o: Any, n: int) -> Any:
    if isinstance(o, dict):
        return {k: _cut(v, n) for k, v in o.items()}
    if isinstance(o, list):
        return [_cut(v, n) for v in o]
    return f"{o[:n]} [asmh: {len(o) - n} more characters]" if isinstance(o, str) and len(o) > n else o


def history_of(messages: Sequence[Mapping[str, Any]], *, task_first: bool = True, argument_chars: int | None = None) -> list[Message]:
    """The conversation as the strategy reads it. `task_first`: the first message is the task. The model's thinking is not repeated as
    text: it is the model's own, not a record of what was done. A text beside tool results is the harness's, not a person's."""
    out: list[Message] = []
    for i, m in enumerate(messages):
        blocks = _blocks(m.get("content"))
        beside = any(b.get("type") == "tool_result" for b in blocks)
        for b in blocks:
            kind = b.get("type")
            if kind == "text":
                text = str(b.get("text") or "")
                if text.strip():
                    guide = beside and text.startswith(REPOSITORY_FILE)           # A-P26-2: part of the bundle from now on
                    out.append(Message("system" if guide else "tool" if beside else str(m.get("role")), text,
                                       verbatim=guide or task_first and i == 0))
            elif kind == "tool_use":
                args = b["input"] if isinstance(b.get("input"), dict) else {}
                touched = (str(args["path"]),) if b.get("name") in ("write", "edit") and args.get("path") else ()
                shown = args if argument_chars is None else _cut(args, argument_chars)
                out.append(Message("assistant", f"[calls {b.get('name')}] {json.dumps(shown, sort_keys=True, ensure_ascii=False)}", touched=touched))
            elif kind == "tool_result":
                out.append(Message("tool", ("[error] " if b.get("is_error") else "") + _text(b.get("content"))))
    return out


def refusals_of(messages: Sequence[Mapping[str, Any]]) -> list[str]:
    """Every call the policy refused in this session, once each: no strategy may forget one (V-XD-03). Beyond _REFUSAL_CHARS the oldest are only
    counted; the archived history holds them."""
    calls: dict[str, str] = {}
    out: dict[str, None] = {}
    for m in messages:
        for b in _blocks(m.get("content")):
            if b.get("type") == "tool_use":
                args = b["input"] if isinstance(b.get("input"), dict) else {}
                calls[str(b.get("id"))] = f"{b.get('name')} {_short(str(args.get('command') or args.get('path') or args.get('kind') or ''))}".strip()
            elif b.get("type") == "tool_result" and (text := _text(b.get("content"))).startswith(_REFUSED):
                out[f"{calls.get(str(b.get('tool_use_id')), 'a call')}: {_short(text, 500)}"] = None
    kept, room = [], _REFUSAL_CHARS
    for x in reversed(out):
        if (room := room - len(x)) < 0:
            break
        kept.append(x)
    left = len(out) - len(kept)
    return [*([f"{left} more, older than these: they are in the archived history"] if left else []), *reversed(kept)]


def told_since(messages: Sequence[Mapping[str, Any]]) -> list[str]:
    """What the run was told after its task, beside no tool result: a refused completion, an answer that was cut off, a refused length."""
    return [text for m in messages[1:] if m.get("role") == "user" and not any(b.get("type") == "tool_result" for b in _blocks(m.get("content")))
            for b in _blocks(m.get("content")) if b.get("type") == "text" and (text := str(b.get("text") or "").strip())]


def handoff_of(messages: Sequence[Mapping[str, Any]], criteria: Sequence[str]) -> str:
    """The reset template (P04 App K.4) from what the conversation shows: calls, their results and the model's last words."""
    calls: dict[str, tuple[str, dict]] = {}
    steps: list[tuple[str, dict, str, bool]] = []
    said = ""
    for m in messages[1:]:
        for b in _blocks(m.get("content")):
            if b.get("type") == "tool_use":
                calls[str(b.get("id"))] = (str(b.get("name")), b["input"] if isinstance(b.get("input"), dict) else {})
            elif b.get("type") == "tool_result" and str(b.get("tool_use_id")) in calls:
                steps.append((*calls[str(b["tool_use_id"])], _text(b.get("content")), bool(b.get("is_error"))))
            elif b.get("type") == "text" and m.get("role") == "assistant" and str(b.get("text") or "").strip():
                said = str(b["text"]).strip()
    good = [s for s in steps if not s[3]]
    touched = sorted({str(a["path"]) for n, a, _t, _e in good if n in ("write", "edit") and a.get("path")})
    done = [f"{n} {a.get('kind')}: {_short(t)}" for n, a, t, _e in good if n == "propose" and a.get("schema_only") is not True]
    done += [f"ran `{_short(str(a.get('command')))}`" for n, a, _t, _e in good if n == "shell"][-_LAST_COMMANDS:]
    failed = [f"{n} {_short(str(a.get('path') or a.get('command') or a.get('kind') or ''))}: {_short(t)}"
              for n, a, t, e in steps[-_LAST_STEPS:] if e]
    return handoff_summary(objective="The task at the top of this message, unchanged.",
                           criteria=list(criteria) or ["Those of the task at the top of this message."],
                           constraints=["Those of the task at the top of this message.", *(f"Refused by policy: {x}" for x in refusals_of(messages))],
                           done=done, touched=touched,
                           open_problems=[*(f"You were told: {_cut(x, _NOTE_CHARS)}" for x in told_since(messages)[-_LAST_NOTES:]), *failed], next_step=said[-1000:])


class RunContext:
    def __init__(self, strategy: Mapping[str, Any], *, window_tokens: int, files_root: Path, files_prefix: str = "",
                 criteria: Sequence[str] = (), on_compaction: Callable[[Mapping[str, Any]], None] = lambda _r: None):
        """`files_root`: where the run can write; `files_prefix`: how the model names that place."""
        self.name, self.criteria, self.on_compaction = str(strategy["strategy"]), list(criteria), on_compaction
        self.on = strategy.get("guard") is True      # off (CR-0102): the runtime's session is as Pi keeps it, and nothing here looks at it
        self.files_root, self.files_prefix = Path(files_root), files_prefix
        self.guard = ContextGuard(window_tokens, tuple(strategy["thresholds"]))
        self.full = len(self.guard.thresholds)
        self.tokens: int | None = None           # the provider's count of the last answered request
        self.overflows, self._forced = 0, False
        self._can_shorten = False                # False before the first answer (there is only the task), and once nothing was left to drop
        self.kept: list[Message] | None = None   # what the last compaction kept
        self._task: str | None = None            # digest of the session's first message
        self.replaced: dict[str, Any] = {}       # {"from", "message"}: applied to every request from now on
        self._prefix = ""                        # digest of the messages it stands for
        self.archives = 0
        self.dual = (strategy.get("optional") or {}).get("dual_memory")          # FR-CX-04 (asmh.context.optional_strategies), or None
        self._remembered = 0                     # the length of the session the last dual memory was made of

    # ------------------------------------------------------------------------------------------- what the provider said
    def answered(self, call: Mapping[str, Any]) -> None:
        if call.get("error") or call.get("status") != 200 or not isinstance(call.get("input_tokens"), int):
            return
        self._can_shorten = True
        if not is_overflow(call):               # an answer the window cut off is itself a refused length: it starts no new count
            self.overflows = 0
        self.tokens = sum(int(call.get(k) or 0) for k in ("input_tokens", "cache_read_tokens", "cache_write_tokens"))

    def overflow(self, call: Mapping[str, Any] | None) -> bool:
        """The run's last call failed for its length: whether another try, on a compacted context, may follow."""
        if not self.on or self.name == "continue" or not is_overflow(call) or self.overflows >= OVERFLOWS or not self._can_shorten:
            return False
        self.overflows, self._forced = self.overflows + 1, True
        return True

    # ------------------------------------------------------------------------------------------- the next request
    def request(self, messages: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
        if not self.on:
            return {}
        if not messages:
            raise ValueError("a request without messages")
        task = _digest(messages[:1])
        self._task = self._task or task
        if task != self._task:                   # a session started anew, without the task: never sent, whatever it would answer
            raise ValueError("the session no longer begins with the run's task")
        n = self.replaced.get("from", 0)
        if n and (n > len(messages) or _digest(messages[:n]) != self._prefix):
            # another history than the one the message stands for: it says nothing about this one
            self.kept, self.replaced, n = None, {}, 0
        if self.name == "continue":
            return {}
        history = [*(self.kept or []), *history_of(messages[n:], task_first=not n, argument_chars=ARGUMENT_CHARS)]
        estimate = self._estimate(messages, n)
        stage = self.guard.observe(provider_prompt_tokens=self.tokens, local_estimate_tokens=estimate, overflow_error=self._forced)
        if stage is not None:
            self._compact(messages, history, stage)
        elif self.dual and len(messages) > self._remembered and (parts := dual_memory_bundle(messages, **self.dual)):
            self._remember(messages, parts["summary_to"])
        return self.replaced

    def _remember(self, messages: Sequence[Mapping[str, Any]], summary_to: int) -> None:
        """Dual memory (LLD C12.4): the task, a summary of the whole history before the last turns, and those turns word for word."""
        self._remembered = len(messages)
        touched = tuple(sorted({a for m in history_of(messages) for a in m.touched}))
        rel = f"{ARCHIVE_DIR}/{self.archives + 1}.jsonl"
        shown = [m for m in history_of(messages[:summary_to]) if m.verbatim]
        kept = [*shown, Message("system", handoff_of(messages[:summary_to], self.criteria)), *history_of(messages[summary_to:], task_first=False)]
        if refused := refusals_of(messages[:summary_to]):
            kept.append(Message("system", "\n- ".join([_REFUSALS, *refused]) + "]"))
        kept.append(Message("system", f"{_ARCHIVED}{self.files_prefix}{rel}; files changed so far: {', '.join(touched) or 'none'}]"))
        message = self._message(messages[0], kept)
        if (after := _tokens([message])) < (before := self._estimate(messages, self.replaced.get("from", 0))):
            self._replace(messages, kept, message, touched, rel, {"strategy": "dual_memory", "stage": 0, "full": False, "source": "turns",
                                                                  "before_tokens": before, "after_tokens_estimate": after})

    def _estimate(self, messages: Sequence[Mapping[str, Any]], n: int) -> int:
        return _tokens([*([self.replaced["message"]] if n else []), *messages[n:]])

    def _compact(self, messages: Sequence[Mapping[str, Any]], history: list[Message], stage: int) -> None:
        before, source = self.guard.last_tokens, self.guard.last_source
        full = stage >= self.full or self.name == "reset"
        touched = tuple(sorted({a for m in history_of(messages) for a in m.touched}))
        if self.name == "reset":
            kept = [m for m in history if m.verbatim]
        else:
            kept = list(compact(history, stage=stage, full_stage=self.full).messages)
            if not full and kept == history:
                return                                     # no older tool output to collapse yet
            kept = [m for m in kept if not m.text.startswith((_ARCHIVED, _REFUSALS))]          # the notes below name the newest archive and all refusals
            shown = "\n".join(" ".join(m.text.split()) for m in kept if m.role == "tool")
            if refused := [x for x in refusals_of(messages) if x.partition(": ")[2] not in shown]:
                kept.append(Message("system", "\n- ".join([_REFUSALS, *refused]) + "]"))
        rel = f"{ARCHIVE_DIR}/{self.archives + 1}.jsonl"
        archive = self.files_prefix + rel
        kept.append(Message("system", f"{_ARCHIVED}{archive}; files changed so far: {', '.join(touched) or 'none'}]"))
        if self.name == "reset":
            kept.append(Message("system", handoff_of(messages, self.criteria)))
        message, self._forced = self._message(messages[0], kept), False
        after = _tokens([message])
        if after >= self._estimate(messages, self.replaced.get("from", 0)):
            self._can_shorten = not full
            return
        self._replace(messages, kept, message, touched, rel, {"strategy": self.name, "stage": stage, "full": full, "source": source,
                                                              "before_tokens": before, "after_tokens_estimate": after})

    def _replace(self, messages: Sequence[Mapping[str, Any]], kept: list[Message], message: dict[str, Any], touched: Sequence[str], rel: str,
                 record: Mapping[str, Any]) -> None:
        self._archive(messages, touched, rel)
        self.kept, self.replaced, self._prefix = kept, {"from": len(messages), "message": message}, _digest(messages)
        self.tokens = None                                 # the old count says nothing about the new context
        if record["after_tokens_estimate"] < self.guard.thresholds[0] * self.guard.window_tokens:
            self.guard.reset()
        self.on_compaction({**record, "archive": self.files_prefix + rel, "touched": list(touched), "messages": len(messages)})

    def _archive(self, messages: Sequence[Mapping[str, Any]], touched: Sequence[str], rel: str) -> None:
        """The whole uncompacted history of the session, one entry a line, and at its end the files the run changed."""
        rows: list[dict[str, Any]] = [{"role": m.role, "text": m.text, "verbatim": m.verbatim} for m in history_of(messages)]
        rows.append({"artifacts_touched": list(touched)})
        try:
            p = self.files_root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
        except (OSError, ValueError) as e:
            raise ArchiveFailed(f"the history could not be archived at {self.files_prefix}{rel}: {type(e).__name__}: {e}"[:500]) from e
        self.archives += 1

    @staticmethod
    def _message(task: Mapping[str, Any], kept: Sequence[Message]) -> dict[str, Any]:
        """One user message: the task as it was sent, then the record of what happened since."""
        who = {"assistant": "YOU", "tool": "RESULT", "user": "USER", "system": "HARNESS"}
        record = "\n\n".join(f"{who.get(m.role, m.role)}: {m.text}" for m in kept if not (m.verbatim and m.role == "user"))
        note = ("[asmh: your conversation was made shorter to fit the context window. Above is your task, unchanged. Below is the record of what "
                "was done so far, oldest first; older results are shortened. Files are as they are now in the workspace. Go on with the task.]")
        return {"role": "user", "content": [*_unmarked(_blocks(task.get("content"))), {"type": "text", "text": f"{note}\n\n{record}"}]}


__all__ = ["ARCHIVE_DIR", "ArchiveFailed", "OVERFLOWS", "RunContext", "handoff_of", "history_of", "is_overflow"]
