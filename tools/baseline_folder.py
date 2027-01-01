"""What the paid pipeline baseline knows about its own folder when it is started again (V-VC-01, V-VC-03, V-VC-05; FR-EV-03, FR-EV-12).

`starts.jsonl` lies beside the trial journal, one line each, flushed before what it speaks of happens:
* `settings`: what every start must have in common and the comparison does not name (prices, limits, the guest's programs);
* `start`: a start of the run and the reservation it spends under. A reservation belongs to one process for good
  (asmh/security/reservation_registry.py), so each start after an interruption needs a new one;
* `trial`: a trial begins. One that began and is not in the journal was interrupted;
* `stopped`: the provider key was seen in a guest's output, with a salted fingerprint of that key: no start goes on with the same key;
* `gave_up`: the run itself ended because these trials were lost to the provider, the reservation or the grader (V-ZC-01). They go back to
  "not run" when the run goes on. A trial that somebody else ended (a kill, a cut, a cancelled job) does not: who may end a trial at will
  must not get another try for it. A trial lost while the run went on stays a failure of the infrastructure with score 0 (P08#03);
  No trial begins more than 1 + RERUNS times, whatever ended its attempts (CR-0097 clause 8: the bound is fixed before the first trial and is
  one of the settings). After the last attempt it stays a failure of the infrastructure with score 0;
* `set_aside`: what such a trial had cost, under which reservation. The money is in the report, outside every trial.

What a reservation's account in the runner's registry holds beyond the usage logs of its trials is a call that was in flight when the
process died: its maximum is counted, since nobody knows what it cost.

Trust: whoever can write this file can write the journal and the report beside it, so it proves no more than they do. The money does not
rest on it: the registry and its witness lie elsewhere. ABSENT with paid trials in the folder: refused. Changed settings: refused."""
from __future__ import annotations

import fcntl
import hashlib
import hmac
import json
import secrets
import threading
from pathlib import Path
from typing import Any, Callable, Mapping

from asmh.core.api import line_log
from asmh.security import reservation_registry

FILE = "starts.jsonl"
RERUNS = 2                             # how often one trial may begin again after its attempts were lost


def logged(log: Path) -> tuple[int, float | None]:
    """(calls that cost something, charged USD) of a gateway usage log; None when its last line was cut off, so that what the call cost is not
    known. A call that was refused before it was sent, never sent, or refused by the provider costs nothing: no model answered it."""
    lines = log.read_text().splitlines() if log.exists() else []
    try:
        charged = [float(json.loads(x).get("charged_usd", 0.0)) for x in lines]
        return sum(c != 0 for c in charged), sum(charged)
    except (ValueError, TypeError, AttributeError):
        return len(lines), None


def _print_of(key: str, salt: str) -> str:
    return hmac.new(bytes.fromhex(salt), key.encode(), hashlib.sha256).hexdigest()


class BaselineFolder:
    def __init__(self, out: Path, settings: Mapping[str, Any], *, reservation: str | None, key: Callable[[], str]):
        """Refuses (SystemExit, before anything is claimed or spent) a folder this start may not go on with."""
        self.out, self.reservation, self._lock = Path(out), reservation, threading.Lock()
        self.path = self.out / FILE
        paid = any(p.stat().st_size for p in self.out.glob("*/*/trial-*/sample-*/usage.jsonl"))
        if paid and not (self.path.is_file() and self.path.stat().st_size):
            raise SystemExit(f"refused: {self.out} holds trials that called the model and no {FILE} that names them; use a new --out folder")
        self.out.mkdir(parents=True, exist_ok=True)
        self._file = open(self.path, "a+b")                    # noqa: SIM115 - held, with its lock, as long as the run lasts
        try:
            fcntl.lockf(self._file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            self._file.close()
            raise SystemExit(f"refused: another process runs the baseline of {self.out}") from None
        self._file.seek(0)
        raw = self._file.read()
        whole = raw[:raw.rfind(b"\n") + 1]                     # what follows the last line end was cut off: it had not happened yet
        self._file.truncate(len(whole))
        try:
            self.lines = [json.loads(x) for x in whole.splitlines()]
            before = [x["settings"] for x in self.lines[:1]]
        except (ValueError, KeyError, TypeError):
            raise SystemExit(f"refused: {self.path} is not the record of a baseline; use a new --out folder") from None
        settings = json.loads(json.dumps({**settings, "reruns_per_trial": RERUNS}))
        if before and before[0] != settings:
            other = sorted(k for k in {*before[0], *settings} if before[0].get(k) != settings.get(k))
            raise SystemExit(f"refused: {self.out} was started with other settings ({', '.join(other)}): half of its trials would not be "
                             "comparable with the rest; use the same command or a new --out folder")
        for x in self.lines:
            if "stopped" in x and hmac.compare_digest(_print_of(key(), x["salt"]), x["key"]):
                raise SystemExit(f"refused: {x['stopped']}, in {x['trial']}, and the provider key is still the same: replace the key first")
        self._finished: dict[str, float] = {}         # trial -> what the journal says it spent
        self._shares: dict[str, float] = {}
        if not before:
            self._add({"settings": settings})

    def begin(self) -> None:
        """This start goes on: its reservation is claimed. What the earlier starts left open is worked out once, here."""
        journal = self.out / "trials.jsonl"
        for line in journal.read_bytes().splitlines()[1:] if journal.is_file() else ():
            try:
                x = json.loads(line)
                if "reopened" in x:
                    self._finished.pop("{}/{}/trial-{}".format(*x["reopened"]), None)
                    continue
                self._finished[f"{x['configuration']}/{x['task']}/trial-{x['trial']}"] = float(x["result"]["spend_usd"])
            except (ValueError, KeyError, TypeError):
                continue                                       # the journal itself refuses or drops it (trial_journal.py)
        started = self._started()
        for r in {r for r in started.values() if r}:
            unlogged = self._held(r) - sum(self._finished.get(t, self._logged(t)) for t, of in started.items() if of == r) \
                - sum(x["usd"] for x in self._set_aside().values() if x["reservation"] == r)
            lost = [t for t, of in started.items() if of == r and t not in self._finished and t not in self.not_run()]
            if unlogged > 1e-9:
                self._shares |= dict.fromkeys(lost, unlogged / max(1, len(lost)))
        self._add({"start": self.reservation})

    def _started(self) -> dict[str, str | None]:
        """trial -> the reservation it was last begun under."""
        return {x["trial"]: x["reservation"] for x in self.lines if "trial" in x and "stopped" not in x}

    def gave_up(self, trials: list[str], why: str) -> None:
        self._add({"gave_up": trials, "why": why})

    def _used_up(self, trial: str) -> bool:
        return sum(x.get("trial") == trial and "stopped" not in x for x in self.lines) > RERUNS

    def not_run(self) -> dict[str, str]:
        """trial -> why, for each whose loss ended the run and that was not begun again since; without those that may not begin again."""
        out: dict[str, str] = {}
        for x in self.lines:
            if "trial" in x:
                out.pop(x["trial"], None)
            out |= dict.fromkeys(x.get("gave_up", ()), x.get("why", ""))
        return {t: why for t, why in out.items() if not self._used_up(t)}

    def run_again(self) -> dict[str, list[str]]:
        """trial -> why each earlier attempt was lost, for each that was begun again after its loss had ended the run (V-WAA-03)."""
        out: dict[str, list[str]] = {}
        lost: dict[str, str] = {}
        for x in self.lines:
            if "trial" in x and "stopped" not in x and x["trial"] in lost:
                out.setdefault(x["trial"], []).append(lost.pop(x["trial"]))
            lost |= dict.fromkeys(x.get("gave_up", ()), x.get("why", ""))
        return out

    def _set_aside(self) -> dict[str, dict]:
        """By the folder it went to: a start that died between the line and the move writes the same line again."""
        return {x["set_aside"]: x for x in self.lines if "set_aside" in x}

    def _put_aside(self, trial: str, why: str | None = None) -> None:
        old = self.out / trial
        if not old.exists():
            return
        n = next(n for n in range(1, 10_000) if not (old.parent / f"unanswered-{n}-{old.name}").exists())
        to = old.parent / f"unanswered-{n}-{old.name}"
        if why is not None:
            self._add({"set_aside": str(to.relative_to(self.out)), "of": trial, "reservation": self._started().get(trial),
                       "usd": self._logged(trial), "why": why})
        old.rename(to)

    @staticmethod
    def _held(reservation: str) -> float:
        return float(reservation_registry.account(reservation).get("exposure_usd") or 0.0)

    def _logged(self, trial: str) -> float:
        return sum(logged(p)[1] or 0.0 for p in (self.out / trial).glob("sample-*/usage.jsonl"))

    def _add(self, line: dict) -> None:
        with self._lock:
            line_log.append_line(self._file, json.dumps(line, sort_keys=True).encode())
            self.lines.append(line)

    def trial(self, trial: str) -> None:
        self._add({"trial": trial, "reservation": self.reservation})

    def leaked(self, trial: str, key: str) -> None:
        salt = secrets.token_hex(16)
        self._add({"stopped": "the provider key was found in the output of a guest", "trial": trial, "salt": salt, "key": _print_of(key, salt)})

    def lost(self, trial: str, budget_usd: float) -> dict | None:
        """What an interrupted trial of an earlier start cost, or None: it may run, since no model ever answered it (V-XC-03) or its loss
        ended the run (V-ZC-01). What its folder holds is set aside, so that the new attempt starts with an empty one."""
        if (gave_up := self.not_run().get(trial)) is not None:
            self._put_aside(trial, gave_up)
            return None
        seen = [logged(p) for p in sorted((self.out / trial).glob("sample-*/usage.jsonl"))]
        share = self._shares.get(trial, 0.0)
        if not share and not any(calls for calls, _ in seen) and not self._used_up(trial):
            self._put_aside(trial)
            return None
        known = budget_usd if any(charged is None for _, charged in seen) else sum(charged for _, charged in seen)
        leak = next((x["stopped"] for x in self.lines if "stopped" in x and x["trial"] == trial), None)
        return {"spend": min(budget_usd, known + share), "samples": [{"calls": calls, "spend": charged} for calls, charged in seen],
                "why": (f"the run was stopped: {leak}" if leak else "the run was interrupted during this trial")
                + (f"; it began {1 + RERUNS} times, the most that was fixed before the run" if self._used_up(trial) else "")
                + (f"; a call in flight then is counted with its maximum, USD {share:.6f}" if share else "")}

    def account(self, in_trials_usd: float) -> dict:
        """For the report: the starts, why one stopped, and all the money their reservations hold against what the trials show."""
        starts = [x["start"] for x in self.lines if "start" in x]
        held = {r: round(self._held(r), 6) for r in dict.fromkeys(starts) if r}
        return {"starts": len(starts), "reservations_usd": held, "in_trials_usd": round(in_trials_usd, 6),
                "not_in_a_trial_usd": round(max(0.0, sum(held.values()) - in_trials_usd), 6),
                "set_aside": [{"trial": x["of"], "usd": round(x["usd"], 6), "why": x["why"]} for x in self._set_aside().values()],
                "stopped": [{k: x[k] for k in ("stopped", "trial")} for x in self.lines if "stopped" in x]}

    def close(self) -> None:
        self._file.close()


__all__ = ["BaselineFolder", "FILE", "RERUNS", "logged"]
