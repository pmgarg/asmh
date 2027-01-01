"""Judge calibration, requalification and revocation (S1.17.13; FR-VR-31, LLD C13.9/C13.22, SR-02, final audit J04).

A semantic judge (an LLM rubric judge) has PASS authority only through a CURRENT calibration of its exact configuration. This module
is the controller's record of that authority; it is a faithful port of the reference kernel (``calibrate_judge``,
``judge_qualification``, ``register_calibration_items``, ``revoke_judge_calibration``, ``semantic.derive_calibration``):

* Qualification is decided by the LATEST record for (rubric family, judge identity). A later failing requalification, an expired
  report, an INVALID_RUN or a revocation removes authority at once; an older pass is kept for audit, never as a fallback.
* The judge identity is (provider, model id, model version, prompt digest) in canonical form: versions and digests have one
  spelling (``model_version``, ``digest_id``); provider and model keep every character except case and surrounding space.
* Every calibration is made on labelled item sets that registered humans put in the controller's store
  (:meth:`JudgeRegistry.register_calibration_items`). Labellers, positive and negative counts are derived from the sets, the
  confusion counts must match the labels (decided + abstained = items), no item (content digest) is reused by a later calibration
  of the same configuration, and after a failed or revoked qualification only sets registered after it count. A result on stale
  or reused items never grants authority, but a non-passing one is recorded (it suspends the judge).
* Once the key is known, every attempt is recorded: a run that fails a precondition is an INVALID_RUN record (it suspends the
  judge) and the call is then refused.
* Metrics and status are derived (SR-02): Cohen's kappa, false positive and negative rates and their Wilson 95% upper bounds,
  required sample sizes, independent human labellers, abstention bound and per-risk-class coverage. Thresholds come from the
  versioned policy; data may only tighten them (:func:`policy_threshold`).
* A HIGH or CRITICAL job also needs that class's breakdown, backed by tagged items, to derive CALIBRATED on its own counts.
* The calibrated-judge capability is available from phase 4 (capability-availability.yaml); before that every qualification is
  refused and judged items route to HUMAN_REVIEW (the fallback).

Deviation from the reference's storage (no contract change): the K5 judge-calibration-report status enum has no REVOKED value, so
a revocation is its own controller record (``record:judge_revocation``) that takes part in the same "latest record decides" order.
"""
from __future__ import annotations

import math
import re
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Iterable, Mapping, Sequence

from asmh.core.api import PolicyDenied, RUNTIME_PHASE, ValidationError, bytes_digest, canonical_json, new_id, quotas, thaw
from asmh.schemas import k5
from asmh.verify import policy as _P
from asmh.verify.policy import policy_threshold

# ---------------------------------------------------------------------------------------------------------- policy (SR-02)
POLICY = {k: v for k, v in _P.POLICY.items() if k.startswith("calibration_")}
POLICY_VERSION = _P.POLICY_VERSION
POLICY_MIN_KAPPA = POLICY["calibration_min_kappa"]
POLICY_MAX_ERR = POLICY["calibration_max_fpr"]
MAX_VALID_DAYS = 90
RISK_CLASSES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
RISK_CLASSES_NEEDING_BREAKDOWN = ("HIGH", "CRITICAL")
CALIBRATED_JUDGE_FROM_PHASE = 4           # capability-availability.yaml: calibrated_judge available_from_phase (test-checked)
LABELLER_ROLES = frozenset({"qa", "reviewer", "owner"})
REVOKER_ROLES = frozenset({"qa", "owner"})
COUNT_KEYS = ("tp", "fn", "fp", "tn", "abstain")
Z95 = 1.959963984540054
THRESHOLD_DOMAINS = {k[len('calibration_'):]: v for k, v in _P.DOMAINS.items() if k.startswith('calibration_')}


_finite = _P.finite


def wilson_upper(k: int, n: int, z: float = Z95) -> float:
    if n == 0:
        return 1.0
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    r = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return min(1.0, (c + r) / d)


def min_n_for_bound(bound: float, z: float = Z95) -> int:
    """Smallest n for which zero observed errors gives a Wilson upper bound <= bound."""
    return math.ceil(z * z * (1 - bound) / bound - 1e-9)


# ---------------------------------------------------------------------------------------------------------- canonical identity
_CC = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def _clean(s: str) -> str:
    s = unicodedata.normalize("NFKC", s)
    s = "".join(ch for ch in s if unicodedata.category(ch) != "Cf")
    return _CC.sub("", s)


def labeller_name(v) -> str | None:
    """Labeller names for independence: NFKC, case-folded, letters and digits only (over-merging is the safe direction)."""
    if v is None:
        return None
    s = "".join(ch for ch in _clean(str(v)).casefold() if ch.isalnum())
    return s or None


def model_version(v) -> str:
    if v is None:
        return ""
    s = _clean(str(v)).strip().lower()
    if s[:1] == "v" and s[1:2].isdigit():
        s = s[1:]
    parts = re.split(r"[.\-_]", s)
    if s and all(p.isdigit() for p in parts):
        n = [int(p) for p in parts]
        while len(n) > 1 and n[-1] == 0:
            n.pop()
        return ".".join(map(str, n))
    return s


def digest_id(v) -> str:
    if v is None:
        return ""
    s = _clean(str(v)).strip().lower()
    m = re.fullmatch(r"(sha256)[:\-_]?([0-9a-f]{64})", s) or re.fullmatch(r"()([0-9a-f]{64})", s)
    return f"sha256:{m.group(2)}" if m else s


def family_key(f) -> str | None:
    return unicodedata.normalize("NFKC", str(f)).strip().casefold() if f is not None else None


def _jsonable(v: Any) -> Any:
    """Submitted data kept as evidence: non-finite numbers and unknown types become their repr (never dropped, never parsed)."""
    if isinstance(v, Mapping):
        return {str(k): _jsonable(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_jsonable(x) for x in v]
    if isinstance(v, float) and not math.isfinite(v):
        return repr(v)
    if v is None or isinstance(v, (str, int, float, bool)):
        return v
    return repr(v)


def _digest(obj) -> str:
    return bytes_digest(canonical_json(obj))


def judge_identity(judge) -> str:
    """One digest per judge configuration; extra descriptive keys never create a separate identity."""
    m = judge.get("model") if isinstance(judge, Mapping) and isinstance(judge.get("model"), Mapping) else {}
    nm = lambda x: unicodedata.normalize("NFKC", str(x)).strip().lower() if x else None
    return _digest({"provider": nm(m.get("provider")), "name": nm(m.get("model_id", m.get("name"))),
                    "version": model_version(m.get("model_version", m.get("version"))),
                    "prompt_digest": digest_id(judge.get("prompt_digest") if isinstance(judge, Mapping) else None)})


# ---------------------------------------------------------------------------------------------------------- SR-02 derivation
def _parse_ts(v) -> datetime | None:
    if not isinstance(v, str):
        return None
    try:
        d = datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else None


def derive_calibration(rep: Mapping, now: str | None = None) -> dict:
    """Metrics, required sizes and status from the confusion counts (SR-02); the caller may tighten thresholds, never relax them."""
    c = rep.get("confusion") if isinstance(rep.get("confusion"), Mapping) else {}
    th = dict(rep.get("thresholds") or {}) if isinstance(rep.get("thresholds"), Mapping) else {}
    # a finite data value outside the threshold's domain (an error-rate bound <= 0, a rate above 1) cannot be met: fail closed
    # (the reference divides by zero on 0); non-numbers are ignored and the policy value applies
    th_domain_ok = all(not _finite(th.get(k)) or (lo <= th[k] <= hi and th[k] != ex) for k, (lo, hi, ex) in THRESHOLD_DOMAINS.items())
    th = {k: (v if not _finite(v) or (THRESHOLD_DOMAINS[k][0] <= v <= THRESHOLD_DOMAINS[k][1] and v != THRESHOLD_DOMAINS[k][2])
              else None) for k, v in th.items() if k in THRESHOLD_DOMAINS}
    cs = rep.get("calibration_set") if isinstance(rep.get("calibration_set"), Mapping) else {}
    counts_ok = all(type(c.get(k, 0)) is int and c.get(k, 0) >= 0 for k in COUNT_KEYS) and set(c) <= set(COUNT_KEYS)
    g = lambda k: c.get(k, 0) if type(c.get(k, 0)) is int else 0
    th["min_kappa"] = policy_threshold("calibration_min_kappa", th.get("min_kappa"), "higher")
    th["max_fpr"] = policy_threshold("calibration_max_fpr", th.get("max_fpr"))
    th["max_fnr"] = policy_threshold("calibration_max_fnr", th.get("max_fnr"))
    max_ab = policy_threshold("calibration_max_abstain_rate", th.get("max_abstain_rate"))
    tp, fn, fp, tn, ab = (g(k) for k in COUNT_KEYS)
    neg, pos = fp + tn, tp + fn
    n = neg + pos
    fpr = fp / neg if neg else 1.0
    fnr = fn / pos if pos else 1.0
    po = (tp + tn) / n if n else 0.0
    pe = (((tp + fp) * pos) + ((fn + tn) * neg)) / (n * n) if n else 1.0
    kappa = (po - pe) / (1 - pe) if pe < 1 else 0.0
    fpr_u, fnr_u = wilson_upper(fp, neg), wilson_upper(fn, pos)
    req = {"negatives": min_n_for_bound(th["max_fpr"]), "positives": min_n_for_bound(th["max_fnr"])}
    raw_lab = list(cs.get("labelled_by") or []) if isinstance(cs.get("labelled_by"), (list, tuple)) else []
    lab = [labeller_name(x) for x in raw_lab]
    jm = (rep.get("judge") or {}).get("model") if isinstance(rep.get("judge"), Mapping) else None
    judge_name = (jm.get("model_id") or jm.get("name")) if isinstance(jm, Mapping) else None
    indep = (len(set(lab)) >= 2 and len(set(lab)) == len(lab) and None not in lab
             and (judge_name is None or labeller_name(judge_name) not in lab))
    cov = n / (n + ab) if n + ab else 0.0
    per_class = rep.get("coverage_by_risk_class") or cs.get("coverage_by_risk_class") or {}
    per_class = per_class if isinstance(per_class, Mapping) else {}

    def _cls_ok(v) -> bool:
        if not isinstance(v, Mapping):
            return False
        d_, a_ = v.get("decided", 0), v.get("abstain", 0)
        if type(d_) is not int or type(a_) is not int or d_ < 0 or a_ < 0:
            return False
        return d_ / max(d_ + a_, 1) >= 1 - max_ab
    class_ok = all(_cls_ok(v) for v in per_class.values())
    nw, vu = _parse_ts(now) if now is not None else None, _parse_ts(rep.get("valid_until"))
    fresh = now is None or (nw is not None and vu is not None and vu > nw)
    ok = (th_domain_ok and counts_ok and indep and (1 - cov) <= max_ab and class_ok and kappa >= th["min_kappa"] and fpr <= th["max_fpr"]
          and fnr <= th["max_fnr"] and fpr_u <= th["max_fpr"] and fnr_u <= th["max_fnr"] and neg >= req["negatives"]
          and pos >= req["positives"] and len(raw_lab) >= 2 and cs.get("negatives", neg) == neg and cs.get("positives", pos) == pos
          and fresh)
    return {"metrics": {"cohen_kappa": round(kappa, 6), "false_positive_rate": round(fpr, 6), "false_negative_rate": round(fnr, 6),
                        "fpr_ci95_upper": round(fpr_u, 6), "fnr_ci95_upper": round(fnr_u, 6),
                        "abstain_rate": round(ab / (n + ab), 6) if n + ab else 0.0, "coverage": round(cov, 6),
                        "independent_labellers": indep, "risk_class_coverage_ok": class_ok},
            "thresholds": {"min_kappa": th["min_kappa"], "max_fpr": th["max_fpr"], "max_fnr": th["max_fnr"], "max_abstain_rate": max_ab},
            "required_sizes": req, "status": "CALIBRATED" if ok else "NOT_CALIBRATED"}


# ---------------------------------------------------------------------------------------------------------- the registry
@dataclass(frozen=True)
class JudgeRecord:
    seq: int
    kind: str              # item_set | report | revocation
    id: str
    record: dict
    status: str
    envelope: Mapping | None = None         # the controller's signature over a report


def _who(principal: Mapping) -> str:
    return f"{principal.get('kind')}:{principal.get('id')}"


@quotas.one_act
@dataclass
class JudgeRegistry:
    """The controller's calibration item store, calibration reports and revocations for one project (C13.9, C13.22)."""
    project_id: str
    clock: Callable[[], str]
    human_roles: Callable[[str], Iterable[str]] = lambda _id: ()     # trusted role records (B's role store)
    engine: object | None = None                                     # TransitionEngine: persisted as record:judge_*
    controller: Mapping = field(default_factory=lambda: {"kind": "service", "id": "verification-controller"})
    enabled_phase: int = RUNTIME_PHASE
    # C13.9: the controller signs every report. `seal(report, bindings)` gives the envelope; `seal_ok(envelope, report, bindings)` says whether it
    # is the controller's signature over exactly this report and these bindings, {project_id, report_id}: a report signed for another project is
    # none here. With `seal_ok` composed, a report without a good signature grants nothing.
    seal: Callable[[Mapping, Mapping], Mapping] | None = None
    seal_ok: Callable[[Mapping, Mapping, Mapping], bool] | None = None
    # why the labels of these item sets do not stand any more ("" or None: they do), asked whenever a judge is measured or used: the people who gave them
    # signed them, and a key that was revoked since counts for nothing.
    labels_stand: Callable[[Sequence[JudgeRecord]], str | None] | None = None
    id_of: Callable[[str], str] = lambda _kind: new_id("art")
    _log: list[JudgeRecord] = field(default_factory=list)

    RECORD_TYPES = {"item_set": "calibration_item_set", "report": "judge_calibration", "revocation": "judge_revocation"}

    def __post_init__(self):
        self._reload()

    def _reload(self) -> None:
        """cp22 Fverify-04 (FR-VR-31: a revocation removes PASS authority at once): with an engine the committed
        records are the log, re-read before every read and every write, so a revocation or report written by another
        registry instance (another process or composition of the project) counts here at once, and a new record is
        numbered after the newest committed one. Same seq from two concurrent writers: ordered by (seq, id)."""
        if self.engine is None:
            return
        rows = []
        with self.engine.store.read() as u:
            for kind, rt in self.RECORD_TYPES.items():
                rows += [(kind, thaw(p.data)) for p in u.projections.list(f"record:{rt}")]
        rows = sorted((r for r in rows if r[1].get("project_id") == self.project_id),
                      key=lambda r: (r[1]["seq"], str(r[1]["id"])))
        self._log = [JudgeRecord(d["seq"], k, d["id"], d["record"], d["status"], d.get("envelope")) for k, d in rows]

    # ------------------------------------------------------------------ helpers
    def _bindings(self, report_id: str) -> dict:
        return {"project_id": self.project_id, "report_id": report_id}

    def _roles(self, principal) -> set[str]:
        if not isinstance(principal, Mapping) or principal.get("kind") != "human":
            return set()
        return set(self.human_roles(str(principal.get("id"))))

    def _put(self, kind: str, record: dict, status: str, *, sealed: tuple[str, Mapping] | None = None) -> JudgeRecord:
        """`sealed`: the id and the envelope of a report that the verification controller's service signed (adopt)."""
        self._reload()
        seq = (self._log[-1].seq + 1) if self._log else 1
        aid, env = sealed or (self.id_of(kind), None)
        if env is None and kind == "report" and self.seal is not None:
            env = thaw(self.seal(record, self._bindings(aid)))
        rec = JudgeRecord(seq, kind, aid, record, status, env)
        if self.engine is not None:
            self.engine.put_record(self.RECORD_TYPES[kind], aid,
                                   {"id": aid, "seq": seq, "project_id": self.project_id, "record": record, "status": status,
                                    **({"envelope": env} if env is not None else {})},
                                   project_id=self.project_id, actor=dict(self.controller), idempotency_key=f"judge:{aid}")
        self._log.append(rec)
        return rec

    def _now(self) -> datetime:
        n = _parse_ts(self.clock())
        if n is None:
            raise ValidationError("controller clock must give an ISO 8601 time with a zone")
        return n

    def get(self, aid: str) -> JudgeRecord | None:
        self._reload()
        return next((r for r in self._log if r.id == aid), None)

    def records(self, kind: str | None = None) -> tuple[JudgeRecord, ...]:
        self._reload()
        return tuple(r for r in self._log if kind is None or r.kind == kind)

    def _key_of(self, r: JudgeRecord) -> tuple[str | None, str]:
        return family_key(r.record.get("rubric_family")), judge_identity(r.record.get("judge"))

    def _mine(self, family: str, ident: str) -> list[JudgeRecord]:
        self._reload()
        return [r for r in self._log if r.kind in ("report", "revocation") and self._key_of(r) == (family, ident)]

    def latest(self, family, judge) -> JudgeRecord | None:
        """The current qualification record of (family, judge identity): the newest report or revocation."""
        mine = self._mine(family_key(family), judge_identity(judge))
        return mine[-1] if mine else None

    # ------------------------------------------------------------------ item store
    def register_calibration_items(self, items: Iterable[Mapping], principal: Mapping) -> str:
        """A registered human with a labeller role (qa, reviewer, owner) registers labelled items; returns the item set id."""
        if not (self._roles(principal) & LABELLER_ROLES):
            raise PolicyDenied("calibration items are labelled by a registered human with the qa, reviewer or owner role")
        its = []
        for i in list(items):
            if not isinstance(i, Mapping):
                raise ValidationError("calibration item must be an object")
            rc = i.get("risk_class")
            if rc is not None and str(rc).upper() not in RISK_CLASSES:
                raise ValidationError("unknown risk class on a calibration item")
            if i.get("label") not in ("POSITIVE", "NEGATIVE"):
                raise ValidationError("calibration item label must be POSITIVE or NEGATIVE")
            its.append(dict({"id": str(i["id"]), "content_digest": digest_id(i["content_digest"]), "label": i["label"]},
                            **({"risk_class": str(rc).upper()} if rc is not None else {})))
        if not its:
            raise ValidationError("no items")
        if len({i["content_digest"] for i in its}) != len(its):
            raise ValidationError("an item set lists the same content twice")
        record = {"artifact_type": "CalibrationItemSet", "schema_version": "1.0.0-draft.3", "project_id": self.project_id,
                  "version": 1, "created_at": self.clock(), "produced_by": {"principal": dict(principal)}, "items": its,
                  "labelled_by": {"kind": "human", "id": str(principal.get("id"))}}
        k5().validate("artifacts/calibration-item-set.schema.json", record)
        return self._put("item_set", record, "REGISTERED").id

    # ------------------------------------------------------------------ calibration
    def calibrate(self, family, judge, confusion, thresholds, calibration_set, *, valid_for: int = MAX_VALID_DAYS) -> str:
        """Record a calibration report; metrics and status are derived. Returns the report id; raises after recording an
        INVALID_RUN when a precondition fails, and refuses without a record only when no judge configuration can be named."""
        fam = family_key(family)
        if not fam or not isinstance(judge, Mapping) or not isinstance(calibration_set, Mapping) or not isinstance(confusion, Mapping):
            raise ValidationError("SR-02: a calibration names a rubric family, a judge configuration, a calibration set and confusion counts")
        judge = thaw(judge)
        if isinstance(judge.get("prompt_digest"), str):
            judge["prompt_digest"] = digest_id(judge["prompt_digest"])     # one spelling (RV16-J04-b); the key is then known
        try:
            k5().validate("artifacts/judge-calibration-report.schema.json", {"rubric_family": str(family), "judge": judge,
                                                                             "status": "INVALID_RUN", "invalid_reasons": ["probe"],
                                                                             "submitted": {}})
        except ValidationError as e:
            raise ValidationError(f"SR-02: the judge configuration is not a K5 judge (model, prompt digest): {e}") from None
        now = self._now()
        ident = judge_identity(judge)
        mine = self._mine(fam, ident)
        PRE: list[str] = []
        if type(valid_for) is not int or not (0 < valid_for <= MAX_VALID_DAYS):
            PRE.append(f"SR-02: calibration validity must be 1..{MAX_VALID_DAYS} days (policy)")
        revoked_sets = [sorted(self.get(r.record["revoked_report"]).record.get("calibration_set", {}).get("item_sets") or [])
                        for r in mine if r.kind == "revocation" and self.get(r.record["revoked_report"])]
        sub_sets = calibration_set.get("item_sets")
        if isinstance(sub_sets, (list, tuple)) and all(isinstance(x, str) for x in sub_sets) and sorted(sub_sets) in revoked_sets:
            PRE.append("SR-02: this calibration set belongs to a revoked qualification; recalibrate on a new, independent set")
        last_bad = max((r.seq for r in mine if r.status != "CALIBRATED"), default=0)
        sets = list(calibration_set.get("item_sets") or [])
        E: list[str] = []
        STALE: list[str] = []
        good: list[JudgeRecord] = []
        if not sets:
            E.append("a calibration needs registered calibration item sets (register_calibration_items)")
        for sid in sets:
            st = self.get(sid) if isinstance(sid, str) else None
            if st is None or st.kind != "item_set":
                E.append(f"{sid} is not a registered calibration item set")
                continue
            if any(g.id == st.id for g in good):
                E.append(f"{sid} is listed twice")
                continue
            if st.seq < last_bad:
                STALE.append(f"{sid} was registered before the latest failed or revoked qualification")
            good.append(st)
        if good and self.labels_stand is not None and (why := self.labels_stand(good)):
            E.append(f"the labels do not stand: {why}")
        items = [i for st in good for i in st.record["items"]]
        item_digests = [i["content_digest"] for i in items]
        used = {d for r in mine if r.kind == "report" for d in r.record.get("item_digests", [])}
        if used & set(item_digests) or len(set(item_digests)) != len(item_digests):
            STALE.append("calibration items reused from an earlier calibration of this judge configuration")
        pos = sum(1 for i in items if i["label"] == "POSITIVE")
        neg = len(items) - pos
        if good and (pos == 0 or neg == 0):
            E.append("a calibration needs both positive and negative registered items")
        if good and len({_who(g.record["labelled_by"]) for g in good}) < 2:
            E.append("a calibration needs item sets labelled by at least two humans")
        if not isinstance(thresholds, Mapping) or set(thresholds) - set(THRESHOLD_DOMAINS) or not all(
                _finite(v) and THRESHOLD_DOMAINS[k][0] <= v <= THRESHOLD_DOMAINS[k][1] and v != THRESHOLD_DOMAINS[k][2]
                for k, v in thresholds.items()):
            E.append("thresholds must be min_kappa, max_fpr, max_fnr, max_abstain_rate as finite numbers in range (data may "
                     "only tighten the policy)")
        cv = {k: confusion.get(k, 0) for k in COUNT_KEYS}
        if not all(type(v) is int and v >= 0 for v in cv.values()) or set(confusion) - set(COUNT_KEYS):
            E.append("confusion counts must be non-negative integers tp, fn, fp, tn, abstain")
        else:
            dp, dn, ab = cv["tp"] + cv["fn"], cv["fp"] + cv["tn"], cv["abstain"]
            if dp > pos or dn > neg or dp + dn + ab != len(items) or (ab == 0 and (dp, dn) != (pos, neg)):
                E.append("confusion counts do not match the registered item labels")
        breakdown = calibration_set.get("coverage_by_risk_class") or {}
        if not isinstance(breakdown, Mapping):
            E.append("coverage_by_risk_class must be an object")
            breakdown = {}
        for cls_, ent in breakdown.items():
            its = [i for i in items if str(i.get("risk_class") or "").upper() == str(cls_).upper()]
            if str(cls_).upper() not in RISK_CLASSES:
                E.append(f"unknown risk class {cls_} in the breakdown")
                continue
            if not its:
                E.append(f"risk-class breakdown {cls_} has no registered items tagged with that class")
                continue
            p_, n_ = sum(1 for i in its if i["label"] == "POSITIVE"), sum(1 for i in its if i["label"] != "POSITIVE")
            conf = ent.get("confusion") if isinstance(ent, Mapping) else None
            if isinstance(conf, Mapping) and (conf.get("tp", 0) + conf.get("fn", 0), conf.get("fp", 0) + conf.get("tn", 0)) != (p_, n_):
                E.append(f"risk-class breakdown {cls_} counts do not match its tagged items ({p_} positive, {n_} negative)")
            dec = ent.get("decided") if isinstance(ent, Mapping) else None
            abst = ent.get("abstain", 0) if isinstance(ent, Mapping) else 0
            if type(dec) is int and type(abst) is int and dec + abst != len(its):
                E.append(f"risk-class breakdown {cls_} decided + abstain != {len(its)} tagged items")
        if E:
            PRE.append("SR-02: " + "; ".join(E))
        if PRE:
            rec = {"artifact_type": "JudgeCalibrationReport", "schema_version": "1.0.0-draft.3", "project_id": self.project_id,
                   "version": 1, "created_at": self.clock(), "produced_by": {"principal": dict(self.controller)},
                   "rubric_family": str(family), "judge": judge, "status": "INVALID_RUN", "invalid_reasons": PRE,
                   "recorded_at": self.clock(), "interim_route": "HUMAN_REVIEW",
                   "submitted": _jsonable({"confusion": thaw(confusion), "thresholds": thaw(thresholds),
                                         "calibration_set": thaw(calibration_set), "valid_for": valid_for})}
            if item_digests:
                rec["item_digests"] = item_digests
            k5().validate("artifacts/judge-calibration-report.schema.json", rec)
            self._put("report", rec, "INVALID_RUN")
            raise ValidationError("calibration refused (recorded as INVALID_RUN): " + "; ".join(PRE), problems=PRE)
        cset = {k: thaw(v) for k, v in calibration_set.items() if k in ("id", "set_id", "coverage_by_risk_class")}
        cset.update(item_sets=[g.id for g in good], labelled_by=sorted({_who(g.record["labelled_by"]) for g in good}),
                    positives=pos, negatives=neg)
        if len(items) >= 30:                     # K5 size minimum; a smaller set derives NOT_CALIBRATED from the counts anyway
            cset["size"] = len(items)
        valid_until = (now + timedelta(days=valid_for)).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        rep = {"rubric_family": str(family), "judge": judge, "confusion": cv,
               "thresholds": _jsonable(thaw(thresholds)) if isinstance(thresholds, Mapping) else {}, "calibration_set": cset,
               "valid_until": valid_until}
        d = derive_calibration(rep, now=self.clock())
        record = {"artifact_type": "JudgeCalibrationReport", "schema_version": "1.0.0-draft.3", "project_id": self.project_id,
                  "version": 1, "created_at": self.clock(), "produced_by": {"principal": dict(self.controller)},
                  "rubric_family": str(family), "judge": judge, "calibration_set": cset, "metrics": d["metrics"],
                  "thresholds": d["thresholds"], "status": d["status"], "valid_until": valid_until, "confusion": cv,
                  "item_digests": item_digests, "required_sizes": d["required_sizes"], "recorded_at": self.clock()}
        if d["status"] != "CALIBRATED":
            record["interim_route"] = "HUMAN_REVIEW"
        if STALE:
            if d["status"] == "CALIBRATED":
                raise ValidationError("SR-02: stale or reused items never grant a qualification: " + "; ".join(STALE), problems=STALE)
            record["stale_items"] = list(STALE)
        k5().validate("artifacts/judge-calibration-report.schema.json", record)
        return self._put("report", record, d["status"]).id

    def adopt(self, report_id: str, report: Mapping, envelope: Mapping) -> str:
        """Take a report that the verification controller's service computed and signed (asmh/verify/controller_science.py) into this register, as
        `calibrate` would have written it: over item sets registered here, none of them older than the last failure or revocation of this judge."""
        record = thaw(report)
        if self.seal_ok is None or not self.seal_ok(envelope, record, self._bindings(report_id)):
            raise PolicyDenied("the calibration report does not carry the signature of the project's verification controller")
        k5().validate("artifacts/judge-calibration-report.schema.json", record)
        if (held := self.get(report_id)) is not None:                          # asked again after a crash
            return held.id
        cset, status = record.get("calibration_set") or {}, record["status"]
        sets = [self.get(str(i)) for i in cset.get("item_sets") or ()]
        if status not in ("CALIBRATED", "NOT_CALIBRATED") or any(g is None or g.kind != "item_set" for g in sets) \
                or [i["content_digest"] for g in sets for i in g.record["items"]] != list(record["item_digests"]) \
                or sorted({_who(g.record["labelled_by"]) for g in sets}) != list(cset["labelled_by"]):
            raise ValidationError("the report is not about the calibration item sets that are registered here")
        mine = self._mine(*self._key_of(JudgeRecord(0, "report", report_id, record, status)))
        used = {d for r in mine if r.kind == "report" for d in r.record.get("item_digests", [])}
        if status == "CALIBRATED" and (used & set(record["item_digests"]) or min(g.seq for g in sets) < max((r.seq for r in mine if r.status != "CALIBRATED"), default=0)):
            raise ValidationError("SR-02: stale or reused items never grant a qualification")
        return self._put("report", record, status, sealed=(report_id, thaw(envelope))).id

    def revoke(self, report_id: str, reason: str, principal: Mapping | None = None) -> str:
        """Revoke a calibration (e.g. after a regression found by production sampling); it becomes the newest record of its key.
        The controller, or a registered human with the qa or owner role, may revoke."""
        r = self.get(report_id)
        if r is None or r.kind != "report":
            raise ValidationError("not a calibration report")
        if principal is not None and dict(principal) != dict(self.controller) and not (self._roles(principal) & REVOKER_ROLES):
            raise PolicyDenied("revocation needs the verification controller or a human with the qa or owner role")
        if not str(reason or "").strip():
            raise ValidationError("a revocation needs a reason")
        rec = {"rubric_family": r.record["rubric_family"], "judge": r.record["judge"], "revoked_report": report_id,
               "reason": str(reason), "by": dict(principal or self.controller), "at": self.clock()}
        return self._put("revocation", rec, "REVOKED").id

    # ------------------------------------------------------------------ authority
    def qualification(self, family, judge, risk_class: str | None = None) -> tuple[bool, str]:
        """(ok, reason): may this judge configuration decide items of this rubric family (for a job of this risk class)?"""
        if self.enabled_phase < CALIBRATED_JUDGE_FROM_PHASE:
            return False, f"calibrated judges are not available before phase {CALIBRATED_JUDGE_FROM_PHASE} (fallback HUMAN_REVIEW)"
        fam = family_key(family)
        if not fam or not isinstance(judge, Mapping):
            return False, "no judge configured"
        a = self.latest(fam, judge)
        if a is None:
            return False, "no calibration for this judge configuration"
        if a.status != "CALIBRATED":
            return False, f"current qualification is {a.status}"
        if self.seal_ok is not None and not (a.envelope and self.seal_ok(a.envelope, a.record, self._bindings(a.id))):
            return False, "current qualification is not signed by the verification controller"
        if self.labels_stand is not None:
            sets = [self.get(i) for i in a.record["calibration_set"].get("item_sets") or ()]
            if not sets or None in sets or (why := self.labels_stand(sets)):
                return False, f"the labels behind the current qualification do not stand: {why if sets and None not in sets else 'their item sets are not here'}"
        vu, now = _parse_ts(a.record.get("valid_until")), self._now()
        if vu is None or vu <= now:
            return False, "current qualification expired"
        risk = str(risk_class or "").upper()
        if risk in RISK_CLASSES_NEEDING_BREAKDOWN:
            br = a.record["calibration_set"].get("coverage_by_risk_class") or {}
            ent = next((v for k, v in br.items() if str(k).upper() == risk), None)
            if ent is None:
                return False, f"calibration has no {risk} risk-class breakdown"
            conf = ent.get("confusion") if isinstance(ent, Mapping) else None
            if not (isinstance(conf, Mapping) and all(type(conf.get(x)) is int and conf[x] >= 0 for x in ("tp", "fn", "fp", "tn"))):
                return False, f"{risk} risk-class breakdown has no confusion counts"
            ab = ent.get("abstain", 0)
            sub = dict(a.record, confusion=dict({k: conf[k] for k in ("tp", "fn", "fp", "tn")}, abstain=ab if type(ab) is int else 0))
            dsub = derive_calibration(sub, now=self.clock())
            if dsub["status"] != "CALIBRATED":
                return False, (f"{risk} risk-class subset is {dsub['status']} (needs negatives>={dsub['required_sizes']['negatives']}, "
                               f"positives>={dsub['required_sizes']['positives']})")
        return True, ""

    def calibrated(self, family, judge, risk_class: str | None = None) -> bool:
        return self.qualification(family, judge, risk_class)[0]

    def route(self, family, judge, risk_class: str | None = None) -> str:
        """JUDGE when the configuration is qualified, else HUMAN_REVIEW (the capability's fallback)."""
        return "JUDGE" if self.calibrated(family, judge, risk_class) else "HUMAN_REVIEW"
