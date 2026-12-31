"""S4.1.2 and S4.5.2: the deployment verifier (FR-RL-03, FR-RL-04, NFR-SE-09; K3 sections 5 and 6; trust policy v3).

It is asked inside the claim of each DEPLOY_* intent and again by the adapter before the target is touched, and at the guards of the release
machine. Each time it reads everything anew: nothing of an earlier answer counts. The checks run in the order of :data:`CHECKS`; the first
one that does not hold names the refusal, and a check that cannot be established (any exception) does not hold.

What it trusts: the owner's signed trust record and the approved trust policy (what is right), the signer's public key register (who
signed), the event log (which manifest, which approval, which merges). It does not trust the release entity or the manifest to say anything
about a file: that comes from the signed statements, opened from the store under the digest the manifest names. A waiver satisfies no check
(K3 section 6; the policy accepts no WAIVED gate until trusted owner records exist)."""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import record_digest, thaw, utc_of
from asmh.gates.api import CurrentVersions as BoundVersions
from asmh.gates.api import NOT_APPLICABLE, binding_problems
from asmh.release.build import newest_report
from asmh.release.model import ENVIRONMENTS, PRODUCTION, STAGE_OF_INTENT, STAGING, manifest_digest, manifest_record, tree_digest
from asmh.release.statements import BLOCKING, LESSER, PROVENANCE, SBOM, VULNERABILITIES, BuildRecords, sbom_invocation, subject_digests
from asmh.release.trust import project_trust
from asmh.security.api import INTEGRATION_CONTROLLER, SETTLED, merge_chain, source_statements_required
from asmh.thread.api import stale_reasons

ACCEPT, REFUSE = "ACCEPT", "REFUSE"
CHECKS = ("manifest.digest_only", "manifest.release", "trust.project_record", "signature.signer", "provenance.dsse", "provenance.subject_digest",
          "provenance.builder_id", "provenance.build_type", "provenance.repository", "provenance.source_commit", "provenance.workflow",
          "provenance.external_parameters", "provenance.build_inputs", "provenance.slsa_level", "source.merge_log", "source.l3_controls", "sbom.record", "sbom.same_build",
          "sbom.dependencies", "vulnerabilities.record", "vulnerabilities.fresh", "vulnerabilities.findings", "vulnerabilities.rated", "gate.state",
          "evidence.signature", "evidence.not_revoked", "evidence.outcome", "evidence.current", "evidence.artifact_digests")
STAGING_CHECKS = ("approval.staging_deploy",)
PRODUCTION_CHECKS = ("evidence.staging_level5", "approval.release")
# What a gate's evidence is about. The items of these three are judged on the release file itself; those of the other gates on the source it
# is built from, whose digests the signed provenance names (K3 section 5: "release digests used by g")
FILE_GATES = frozenset({"SUPPLY_CHAIN", "DATA", "OPERATIONS"})
STAGE_OF_GATE = {**dict.fromkeys(("REQUIREMENTS", "ARCHITECTURE", "FUNCTIONALITY", "REGRESSION", "QUALITY", "SECURITY", "SUPPLY_CHAIN", "COMPLIANCE"), STAGING),
                 "DATA": PRODUCTION, "OPERATIONS": PRODUCTION}
REPORT_AGE = timedelta(hours=24)
CLOCK_SKEW = timedelta(minutes=5)
DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
ARTIFACT_KEYS = frozenset({"name", "digest", "signature_ref", "provenance_ref", "sbom_ref", "vuln_ref"})
LEVEL5_SUITE = "asmh-staging/"                 # + the name of the check: the suite id of its level 5 record
LEVEL5_CHECKS = ("smoke", "recovery", "rollback_rehearsal")
# a release that changes stored data needs all of them: FR-RL-07 the first three, FR-OP-08 the last (personal data and its deletion tests)
DATA_CHECKS = ("migration", "backup_restore", "reconciliation", "privacy")


@dataclass(frozen=True)
class VerifyDecision:
    decision_id: str
    outcome: str                               # ACCEPT | REFUSE
    first_failing_check: str | None            # one of CHECKS and the stage's own, e.g. "provenance.builder_id"
    reason: str
    checked: tuple[str, ...]                   # the checks that passed, in their order
    digests: tuple[str, ...]


class _Enough(Exception):
    """Every check that was asked for holds."""


class _Refused(Exception):
    def __init__(self, check: str, reason: str):
        super().__init__(reason)
        self.check, self.reason = check, reason


def manifest_refusal(manifest: Mapping[str, Any]) -> str | None:
    """FR-RL-04: why a deployment manifest is refused: every artifact is named by its sha256 digest, never by a tag."""
    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, (list, tuple)) or not artifacts:
        return "the manifest names no artifact"
    for a in artifacts:
        if not isinstance(a, Mapping) or not DIGEST.match(str(a.get("digest"))):
            return f"artifact {a.get('name') if isinstance(a, Mapping) else a!r} is not named by a sha256 digest"
        if set(a) - ARTIFACT_KEYS:
            return f"artifact {a.get('name')} is also named by {sorted(set(a) - ARTIFACT_KEYS)}: only the digest names it"
        if ":" in str(a.get("name")) or "@" in str(a.get("name")):
            return f"the name {a.get('name')!r} carries a tag or a reference"
    return None


def signed_checks(manifest: Mapping[str, Any], trust: Mapping[str, Any], policy: Mapping[str, Any], records: BuildRecords,
                  envelope: Callable[[str], Mapping[str, Any]], report_of: Callable[[Mapping[str, Any]], str], now: datetime,
                  stage: str, step: Callable[[str, Callable[[], str | None]], None]) -> None:
    """The checks that rest on the build service's signed statements alone. The verification controller runs the same ones for the gate item
    SUP-1, so a gate and the deployment never disagree about what a good release file is."""
    project = manifest["project_id"]
    for a in manifest["artifacts"]:
        held: dict[str, Any] = {}

        def opened(key: str, ref: str) -> Any:
            held[key] = records.statement(envelope(ref), project)
            return held[key]

        def about(key: str, kind: str) -> str | None:
            st = held[key]
            return None if (st["predicateType"], subject_digests(st)) == (kind, [a["digest"]]) else \
                f"it is a {st['predicateType']} statement about {subject_digests(st)}, not a {kind} one about {a['digest']}"

        def signed() -> str | None:
            opened("prov", a["signature_ref"])
            return None if records.record_signers.get(PROVENANCE) == frozenset(policy["artifact_signers"]) else "the policy names other artifact signers"
        step("signature.signer", signed)

        def attested() -> str | None:
            kind = opened("prov", a["provenance_ref"])["predicateType"]
            return None if kind == PROVENANCE else f"it is a {kind} statement"
        step("provenance.dsse", attested)
        step("provenance.subject_digest", lambda: about("prov", PROVENANCE))
        definition, run = held["prov"]["predicate"]["buildDefinition"], held["prov"]["predicate"]["runDetails"]
        qualified = {b["builder_id"]: b for b in trust["builders"] if b["signing_identity"] in policy["artifact_signers"]}
        builder = qualified.get(run["builder"]["id"])
        step("provenance.builder_id", lambda: None if builder else f"{run['builder']['id']!r} is no builder the owner qualified")
        step("provenance.build_type", lambda: None if definition["buildType"] == builder["build_type"] else f"build type {definition['buildType']!r}")
        parameters = definition["externalParameters"]
        flow, sources = parameters.get("workflow") or {}, [d for d in definition["resolvedDependencies"] if "gitCommit" in (d.get("digest") or {})]
        step("provenance.repository", lambda: None if flow.get("repository") == trust["source_repository"] and [d["uri"] for d in sources] ==
             [f"git+{trust['source_repository']}@refs/heads/{trust['release_branch']}"] else f"built from {flow.get('repository')!r}, {[d['uri'] for d in sources]}")
        want = {"gitCommit": manifest["source_commit"], "gitTree": manifest["source_tree"], "asmhCandidate": manifest["source_digest"]}
        step("provenance.source_commit", lambda: None if sources[0]["digest"] == want else f"built from {sources[0]['digest']}, not {want}")
        step("provenance.workflow", lambda: None if (flow.get("path"), flow.get("digest")) == (trust["workflow"]["path"], trust["workflow"]["digest"])
             else f"built by {flow.get('path')!r} {flow.get('digest')}")
        step("provenance.external_parameters", lambda: None if set(parameters) == {"workflow"} and set(flow) == {"repository", "path", "digest"}
             else f"parameters the owner did not approve: {sorted(set(parameters) | set(flow))}")
        others = {d["uri"]: (d.get("digest") or {}).get("sha256") for d in definition["resolvedDependencies"] if d not in sources}
        packages = {f"pkg:pypi/{n}@{v}" for n, v in manifest["dependencies"].items()}
        step("provenance.build_inputs", lambda: None if set(others) == packages | {"urn:asmh:runtime-manifest", "urn:asmh:build-image"} and
             "sha256:" + str(others["urn:asmh:runtime-manifest"]) == manifest["runtime_manifest"]["digest"] else
             "the build used another runtime manifest or other dependencies than the release names")
        level = policy["slsa"]["min_build_level"][stage]
        step("provenance.slsa_level", lambda: None if builder["level"] >= level else f"the builder is qualified at level {builder['level']}, {stage} needs {level}")

        def sbom() -> str | None:
            opened("sbom", a["sbom_ref"])
            return about("sbom", SBOM)
        step("sbom.record", sbom)
        invocation = run["metadata"]["invocationId"]
        step("sbom.same_build", lambda: None if invocation and sbom_invocation(held["sbom"]["predicate"]) == invocation == manifest["invocation_id"]
             else "the SBOM comes from another build")
        listed = {(c["name"].lower().replace("_", "-").replace(".", "-"), c["version"]) for c in held["sbom"]["predicate"]["components"]}
        step("sbom.dependencies", lambda: None if set(manifest["dependencies"].items()) <= listed else
             f"the SBOM lacks {sorted(set(manifest['dependencies'].items()) - listed)}")

        def report() -> str | None:
            opened("vuln", report_of(a))
            return about("vuln", VULNERABILITIES)
        step("vulnerabilities.record", report)
        seen = held["vuln"]["predicate"]
        step("vulnerabilities.fresh", lambda: _old(now, scan=seen["metadata"]["scanFinishedOn"], database=seen["scanner"]["db"]["version"]))
        bad = sorted({f"{f['id']} in {f['package']} {f['version']}" for f in seen["scanner"]["result"]["findings"] if f["severity"] in BLOCKING})
        step("vulnerabilities.findings", lambda: None if not bad else f"{len(bad)} finding(s) of HIGH or CRITICAL severity: {', '.join(bad[:5])}")
        open_ = sorted({f"{f['id']} in {f['package']} {f['version']}" for f in seen["scanner"]["result"]["findings"] if f["severity"] not in BLOCKING | LESSER})
        step("vulnerabilities.rated", lambda: None if not open_ else f"{len(open_)} finding(s) without an established severity: {', '.join(open_[:5])}")


def _old(now: datetime, **dates: str) -> str | None:
    for what, text in dates.items():
        at = utc_of(text)
        if at is None or not now - REPORT_AGE <= at <= now + CLOCK_SKEW:
            return f"the {what} is of {text}, not of the last 24 hours: scan again"
    return None


class DeploymentVerifier:
    """`policy`: the approved trust policy. `owner`: the register of signers (asmh.evals ReviewerTrust). `envelope(ref)`: a signed statement
    from the artifact store. `gates(view, release id)`: {gate: GateEvaluation}, evaluated now, of every gate of the catalogue.
    `evidence(project id)`: the project's evidence store. `current(view, release id)`: the versions in force (asmh.thread CurrentVersions).
    `staging_allowed(view, release id)`: whether the autonomy matrix allows this staging deployment without a person."""

    def __init__(self, *, policy: Mapping[str, Any], owner: Any, records: BuildRecords, envelope: Callable[[str], Mapping[str, Any]],
                 gates: Callable[[Any, str], Mapping[str, Any]], evidence: Callable[[str], Any], current: Callable[[Any, str], Any],
                 staging_allowed: Callable[[Any, str], bool] | None = None, clock: Callable[[], datetime] | None = None):
        self.policy, self.owner, self.records, self.envelope = policy, owner, records, envelope
        self.gates, self.evidence, self.current, self.staging_allowed = gates, evidence, current, staging_allowed
        self.clock = clock or (lambda: datetime.now(timezone.utc))

    def verify_for_deploy(self, view: Any, release_id: str, stage: str) -> VerifyDecision:
        """K3 section 5 on what is in force now. Any failure and any exception is a REFUSE; it never raises and writes nothing."""
        return self._verify(view, release_id, stage, None)

    def verify_build(self, view: Any, release_id: str) -> VerifyDecision:
        """Only what the build and the source say (L01): the checks before the vulnerability report, by the same rules."""
        return self._verify(view, release_id, STAGING, "vulnerabilities.record")

    def _verify(self, view: Any, release_id: str, stage: str, until: str | None) -> VerifyDecision:
        passed: list[str] = []
        digests: tuple[str, ...] = ()
        failed, reason = None, ""

        def step(name: str, holds: Callable[[], str | None]) -> None:
            if name == until:
                raise _Enough
            try:
                why = holds()
            except Exception as e:  # noqa: BLE001 - K3 section 5: a verifier error refuses
                why = f"it cannot be established ({type(e).__name__}: {e})"
            if why is not None:
                raise _Refused(name, str(why)[:600])
            passed.append(name)
        try:
            digests = self._checks(view, release_id, stage, step)
        except _Enough:
            digests = tuple(a["digest"] for a in manifest_record(view, release_id)["artifacts"])
            if len(digests) != 1:                                                  # it stopped at the first file
                failed, reason = "manifest.release", "a release of this build service has exactly one file"
        except _Refused as e:
            failed, reason = e.check, e.reason
        except Exception as e:  # noqa: BLE001 - as above: a malformed statement breaks between two checks; the next one did not hold
            order = [*CHECKS, *(STAGING_CHECKS if stage == STAGING else PRODUCTION_CHECKS)]
            failed = next((c for c in order if c not in passed), order[-1])
            reason = f"it cannot be established ({type(e).__name__}: {e})"[:600]
        outcome = ACCEPT if failed is None else REFUSE
        at = self.clock().isoformat()
        return VerifyDecision(record_digest([release_id, stage, outcome, failed, reason, list(digests), at]), outcome, failed, reason, tuple(passed), digests)

    def claim_refusal(self, view: Any, intent: Mapping[str, Any]) -> str | None:
        """For the executor's claim (I01, beside `intent_authorization_current`): why this DEPLOY_* intent may not be performed now, or None.
        A refused claim aborts the intent (I08). ROLLBACK is not decided here (K2: always authorised). Other kinds: None."""
        stage = STAGE_OF_INTENT.get(str(intent.get("kind")))
        if stage is None:
            return None
        params = intent.get("params")
        params = params if isinstance(params, Mapping) else {}
        release_id = params.get("release_id")
        d = self.verify_for_deploy(view, str(release_id), stage)
        if d.outcome != ACCEPT:
            return f"{d.first_failing_check}: {d.reason}"
        named = params.get("artifacts") or ()
        if params.get("manifest_digest") != manifest_digest(view, release_id) or [a.get("digest") for a in named] != list(d.digests):
            return "manifest.release: the intent names another manifest or other files than the release"
        return None

    # ------------------------------------------------------------------------------------------------ the checks
    def _checks(self, view: Any, release_id: str, stage: str, step: Callable[[str, Callable[[], str | None]], None]) -> tuple[str, ...]:
        if stage not in ENVIRONMENTS:
            raise _Refused(CHECKS[0], f"no stage {stage!r}")
        m: dict[str, Any] = {}

        def named() -> str | None:
            m.update(manifest_record(view, release_id))
            return manifest_refusal(m)
        step("manifest.digest_only", named)
        step("manifest.release", lambda: _other_release(view, release_id, m))
        trust: dict[str, Any] = {}
        step("trust.project_record", lambda: trust.update(project_trust(view, m["project_id"], owner=self.owner, policy=self.policy)))

        def in_order(name: str, holds: Callable[[], str | None]) -> None:
            step(name, holds)
            if name == "provenance.slsa_level":                                # the source of the file, once its commit is established
                step("source.merge_log", lambda: source_refusal(view, m, trust))
                if source_statements_required(self.policy):                    # CR-0131: before it nobody claims Source L3, and this check is not among the passed ones
                    step("source.l3_controls", lambda: signed_source_refusal(view, m, trust, self.records, self.evidence(m["project_id"]).revoked_ids()))
        signed_checks(m, trust, self.policy, self.records, self.envelope, lambda a: newest_report(view, release_id, a), self.clock(), stage, in_order)
        digests = tuple(a["digest"] for a in m["artifacts"])
        self._gates(view, release_id, stage, m, digests, step)
        return digests

    def _gates(self, view: Any, release_id: str, stage: str, m: Mapping[str, Any], digests: tuple[str, ...], step: Callable[..., None]) -> None:
        got: dict[str, Any] = {}
        needed = [g for g, s in STAGE_OF_GATE.items() if stage == PRODUCTION or s == STAGING]

        def states() -> str | None:
            got.update(self.gates(view, release_id))
            for g in needed:
                ev = got.get(g)
                applies = ev is None or ev.gate != g or ev.applicability.applies
                if ev is None or ev.gate != g or not (ev.state == "PASS" and ev.evidence_ids or ev.state == NOT_APPLICABLE and not applies):
                    return f"gate {g} is {'not evaluated' if ev is None else ev.state}"
            return None
        step("gate.state", states)
        store, current = self.evidence(m["project_id"]), self.current(view, release_id)
        source = {tree_digest(m["source_tree"]), m["source_digest"]}
        used = {i: g for g in needed if got[g].state == "PASS" for i in deciding(store, current, got[g].evidence_ids)}
        held: dict[str, Mapping[str, Any]] = {}
        about = {i: frozenset(digests) if g in FILE_GATES else frozenset(source | set(digests)) for i, g in used.items()}
        self._evidence(store, current, held, about, m, digests, step)
        if stage == STAGING:
            step("approval.staging_deploy", lambda: None if self.staging_allowed is not None and self.staging_allowed(view, release_id) is True else
                 self._approval(view, "STAGING_DEPLOY", release_id, m, digests, held, current))
            return

        def level5() -> str | None:
            why, records = level5_records(store, current, m)
            held.update(records)
            return why
        step("evidence.staging_level5", level5)
        step("approval.release", lambda: self._approval(view, "RELEASE", release_id, m, digests, held, current))

    def _evidence(self, store: Any, current: Any, held: dict[str, Mapping[str, Any]], about: Mapping[str, frozenset[str]], m: Mapping[str, Any],
                  digests: tuple[str, ...], step: Callable[..., None]) -> None:
        def signatures() -> str | None:
            for i in about:
                v = self.records.verify_evidence(store.envelope(i))
                if v.record["id"] != i or v.key_project != m["project_id"] or v.record["project_id"] != m["project_id"]:
                    return f"{i} is not this project's evidence"
                held[i] = v.record
            return None
        step("evidence.signature", signatures)
        revoked = store.revoked_ids()
        step("evidence.not_revoked", lambda: _first(about, lambda i: "it is revoked" if i in revoked else None))
        step("evidence.outcome", lambda: _first(about, lambda i: None if held[i]["result"]["outcome"] == "PASS" else held[i]["result"]["outcome"]))
        step("evidence.current", lambda: _first(about, lambda i: ", ".join(stale_reasons(held[i], current)) or None))
        step("evidence.artifact_digests", lambda: _first(about, lambda i: None if set(held[i]["subject"]["artifact_digests"]) & about[i] and (
            about[i] != frozenset(digests) or about[i] <= set(held[i]["subject"]["artifact_digests"])) else "it is about other files"))

    def _approval(self, view: Any, kind: str, release_id: str, m: Mapping[str, Any], digests: Iterable[str], held: Mapping[str, Any], current: Any
                  ) -> str | None:
        """A person's approval of exactly this manifest, these files and this evidence, granted and not over."""
        own = manifest_digest(view, release_id)
        bound = BoundVersions(current.requirements, frozenset({*digests, own}), frozenset(held), current.policy_bundle_digest)
        why = f"no {kind} approval of {release_id}"
        for p in view.projections("approval"):
            d = thaw(p.data)
            if d.get("kind") != kind or (d.get("subject") or {}).get("id") != release_id or d.get("project_id") != m["project_id"]:
                continue
            b, until = d.get("binds") or {}, _time(d.get("expires_at"))
            problems = [] if p.state == "GRANTED" else [f"is {p.state}"]
            problems += [] if (d.get("approver") or {}).get("kind") == "human" else ["was not decided by a person"]
            problems += [] if until is not None and until > self.clock() else ["is over"]
            problems += binding_problems(d, bound)
            problems += [] if {*digests, own} <= set(b.get("artifact_digests") or ()) else ["does not bind this manifest and its files"]
            problems += [] if set(held) <= set(b.get("evidence_ids") or ()) else ["does not bind the evidence the release rests on"]
            if not problems:
                return None
            why = f"the {kind} approval {p.entity_id} {'; '.join(problems)}"
        return why


def level5_records(store: Any, current: Any, m: Mapping[str, Any]) -> tuple[str | None, dict[str, Mapping[str, Any]]]:
    """(why the staging evidence is not complete or None, {id: record} of the latest record of each due check). The latest one of a check
    decides, whatever it says: an earlier PASS does not outlive a later failure."""
    digests, held = {a["digest"] for a in m["artifacts"]}, {}
    found = store.by_subject({"scope": "STAGING_LEVEL5", "subject": {"source_commit": m["source_commit"]}})
    for check in (*LEVEL5_CHECKS, *(DATA_CHECKS if m["changes_data"] is not False else ())):
        mine = [r for r in found if r["test_suite"]["suite_id"] == LEVEL5_SUITE + check and digests <= set(r["subject"]["artifact_digests"])]
        last = max(mine, key=lambda r: (r["created_at"], r["id"]), default=None)
        if last is None:
            return f"no level 5 record of the check {check} for this release file", held
        problems = _use_problems(last, current, store.revoked_ids(), m["project_id"])
        if problems:
            return f"the level 5 record {last['id']} of {check}: {'; '.join(problems)}", held
        held[last["id"]] = last
    return None, held


def deciding(store: Any, current: Any, ids: Iterable[str]) -> list[str]:
    """The evidence a gate rests on, without what its evaluator left out: a record that decided nothing (UNVERIFIABLE, stale, revoked) and was
    followed by a current one of the same suite about the same item (asmh.gates.evaluator, VER-03). A PASS that a current record of the same check
    about the very same files followed is left out as well: the newer one speaks for it, and the verification service calls the older one
    replaced (asmh/verify/controller_standing.py), so no approval that binds it could ever be used. A FAIL that counts is never left out."""
    records, revoked = [store.get(i) for i in ids], store.revoked_ids()

    def decided(r: Mapping[str, Any]) -> bool:
        return r["id"] not in revoked and r["result"]["outcome"] in ("PASS", "FAIL") and not stale_reasons(r, current)

    def about(r: Mapping[str, Any]) -> tuple[Any, ...]:
        return r["test_suite"]["suite_id"], r["subject"].get("gate_item")

    def exactly(r: Mapping[str, Any]) -> tuple[Any, ...]:
        return r["test_suite"]["suite_id"], r["subject"], r.get("obligation_id"), r.get("scope")

    def followed(r: Mapping[str, Any], same: Any) -> bool:
        return any(same(n) == same(r) and n["created_at"] > r["created_at"] and n["id"] not in revoked and not stale_reasons(n, current) for n in records)
    return [r["id"] for r in records if not followed(r, about if not decided(r) else exactly) or decided(r) and r["result"]["outcome"] == "FAIL"]


def _first(ids: Iterable[str], why: Callable[[str], str | None]) -> str | None:
    return next((f"{i}: {w}" for i in ids if (w := why(i))), None)


def _time(text: Any) -> datetime | None:
    try:
        at = datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    except ValueError:
        return None
    return at if at.tzinfo else None


def _use_problems(record: Mapping[str, Any], current: Any, revoked: Iterable[str], project_id: str) -> list[str]:
    return [*([] if record["project_id"] == project_id else ["another project's"]), *(["revoked"] if record["id"] in set(revoked) else []),
            *([] if record["result"]["outcome"] == "PASS" else [record["result"]["outcome"]]), *(f"stale: {r}" for r in stale_reasons(record, current))]


def _other_release(view: Any, release_id: str, m: Mapping[str, Any]) -> str | None:
    """The release entity and its manifest are about the same thing."""
    p = view.projection("release", release_id)
    if p is None:
        return f"no release {release_id}"
    d = thaw(p.data)
    mine = [{k: a[k] for k in ("name", "digest", "signature_ref", "provenance_ref", "sbom_ref")} for a in m["artifacts"]]
    same = (m["release_id"], m["project_id"], m["source_commit"], mine) == (release_id, d["project_id"], d["source_commit"], d["artifacts"])
    return None if same else "the release names another commit, project or other files than its manifest"


def source_refusal(view: Any, m: Mapping[str, Any], trust: Mapping[str, Any]) -> str | None:
    """SLSA Source track (NFR-SE-09, phase 4): from the release's commit back to the baseline the owner accepted, every revision of the
    protected branch was made by the integration controller and has its provenance record, without a gap. The records are events of the
    hash-chained log, and unsigned: alone they establish no Source L3. The signed statements are :func:`signed_source_refusal`'s.

    All of them are about one repository. Its name in the log is the plane's own word for it; that this is the owner's `source_repository` is
    what the build's signed provenance says about the last commit, and the signed statement about each of them."""
    if m["branch"] != trust["release_branch"]:
        return f"the release is of the branch {m['branch']!r}, not {trust['release_branch']!r}"
    records = [(p, thaw(p.data)) for p in view.projections("record:source_provenance")]
    mine = {d.get("new"): (p, d) for p, d in records if d.get("branch") == m["branch"] and d.get("project_id") == m["project_id"]}
    at, tree, seen, repositories = m["source_commit"], m["source_tree"], set(), set()
    while at != trust["source_baseline"]:
        p, d = mine.get(at, (None, {}))
        if p is None:
            return f"revision {at} of {m['branch']} has no provenance record of the integration controller"
        actors = [dict(e.envelope["actor"]) for e in view.record_provenance("record:source_provenance", p.entity_id)]
        if not actors or any(a != {"id": INTEGRATION_CONTROLLER, "kind": "service"} for a in actors):
            return f"the provenance record of {at} was not written by the integration controller"
        repositories |= {r.get("repo") for _, r in records if (r.get("new"), r.get("branch"), r.get("project_id")) == (at, m["branch"], m["project_id"])}
        if len(repositories) != 1 or not all(repositories):
            return f"the provenance records up to {at} are about more than one repository, or name none: {sorted(map(str, repositories))}"
        if tree is not None and d.get("tree") != tree:
            return f"the provenance record of {at} names another tree"
        if not d.get("gate_evidence") or not d.get("merge_request") or not d.get("intent_id"):
            return f"the provenance record of {at} names no merge or no evidence it was merged on"
        seen.add(at)
        at, tree = d.get("old"), None
        if at in seen:
            return "the provenance records form a circle"
        if at is None:
            return None if trust["source_baseline"] is None else "the branch does not go back to the baseline the owner accepted"
    return None if seen else "the release contains nothing that was merged after the baseline"


def signed_source_refusal(view: Any, m: Mapping[str, Any], trust: Mapping[str, Any], records: Any, revoked: Iterable[str]) -> str | None:
    """CR-0131 (NFR-SE-09, Source L3): the verification controller's signed statements, from exactly the released commit back to the source baseline
    that the owner signed, each the same as its entry in the log, whose merge intent is settled."""
    kept = [thaw(p.data)["envelope"] for p in view.projections("record:source_statement") if p.data.get("project_id") == m["project_id"]]
    chain = merge_chain(kept, records, project_id=m["project_id"], branch=trust["release_branch"], repository=trust["source_repository"], commit=m["source_commit"],
                        tree=m["source_tree"], baseline=trust["source_baseline"], revoked=revoked)
    for rec in chain:
        v, o = rec["verified"], rec["observed"]
        p = view.projection("record:source_provenance", o["log_record"]["id"])
        d = {} if p is None else thaw(p.data)
        said = (v["old"], v["commit"], v["tree"], v["parents"], v["candidate"], [e["id"] for e in v["evidence"]], rec["branch"], o["repository"], o["merge_request"], o["intent"]["id"],
                o["at"], rec["policy"]["trust_policy"], rec["project_id"], v["integration"]["task"], v["integration"]["attempt"], v["integration"]["commit"])
        logged = (d.get("old"), d.get("new"), d.get("tree"), d.get("parents"), d.get("candidate"), d.get("gate_evidence"), d.get("branch"), d.get("repo"), d.get("merge_request"),
                  d.get("intent_id"), d.get("at"), d.get("trust_policy"), d.get("project_id"), d.get("task"), (d.get("integration") or {}).get("attempt_id"), (d.get("integration") or {}).get("commit"))
        if said != logged or record_digest(d) != o["log_record"]["digest"]:
            return f"the signed source provenance of {v['commit']} does not agree with its entry in the event log"
        if getattr(view.projection("side_effect_intent", o["intent"]["id"]), "state", None) not in SETTLED:
            return f"the merge intent of {v['commit']} is not settled in the event log"
    return None


__all__ = ["ACCEPT", "CHECKS", "DeploymentVerifier", "PRODUCTION_CHECKS", "REFUSE", "STAGING_CHECKS", "VerifyDecision", "deciding", "level5_records", "manifest_refusal", "signed_checks",
           "signed_source_refusal", "source_refusal"]
