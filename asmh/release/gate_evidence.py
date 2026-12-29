"""The signed evidence of the gate items that a release itself decides: SUP-1, SUP-2, SEC-1, QLT-2, DAT-1, OPS-1 and OPS-2 (LLD C14.1; gates.yaml).

`ReleaseJudge` runs in the verification controller and signs one GATE_ITEM record per item, whatever the outcome:

* SUP-1: the build's signatures, provenance, builder, repository, commit, workflow and digests, by the deployment verifier's own checks;
* SUP-2: the SBOM, every package in the file admitted, the NOTICE and the licences of the packages and of licensed code in the source, a fresh vulnerability report without a blocking finding;
* SEC-1: the code, its secrets and the running product (code_scan, attack); known vulnerabilities are in SUP-2, which nobody can waive either;
* QLT-2: static analysis, and the answer of SEC-2 about the mutation threshold, which it refers to and never improves (CR-0132);
* OPS-1, OPS-2, DAT-1: read from the level 5 records of this release file, which the controller signed itself: smoke; recovery and rollback
  rehearsal; migration, backup, reconciliation and personal data.

A FAIL is about the release file and stays (the evaluator never lets a later PASS hide one). What may be different tomorrow (an old report,
an admission nobody shows, a service that did not answer) is UNVERIFIABLE: the gate does not pass on it either, and a later answer replaces it.

It verifies everything it is handed (the owner's signature on the trust record, the build service's on its statements, its own on the level
5 records, the digest of the file). What it cannot check and takes from the plane: that a package is admitted now, which level 5 records there
are (it asks for all of this file, and the latest of a check decides), which code in the source is the same as something the plane fetched for the project
(copies of a package in the file, and what the source says of itself, it finds alone) and that the manifest is the registered one; the deployment
verifier reads that again in its own transaction."""
from __future__ import annotations

from datetime import datetime
from importlib import resources
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import AsmhError, PolicyDenied, ReadView, ValidationError, bytes_digest, canonical_json, new_id, record_digest, thaw, workdirs
from asmh.release import attack, build, bundle, code_scan, deploy_verifier, embedded, licence_texts, licensing, operations, router, scanners, targets, trust
from asmh.release.deploy_verifier import DATA_CHECKS, LEVEL5_CHECKS, LEVEL5_SUITE, signed_checks
from asmh.release.model import STAGING, manifest_record, signer, tree_digest

OUTCOMES = ("PASS", "UNVERIFIABLE", "FAIL")     # the later, the worse
LATER = "it could not be established now: "   # nothing about the release: it is asked again
SUITE = "asmh-release-gates/"                  # + the item: the gate evaluator lets a later answer replace an open one per suite
VERIFIER = "asmh-verification-controller"
GATE = {"SUP-1": "SUPPLY_CHAIN", "SUP-2": "SUPPLY_CHAIN", "SEC-1": "SECURITY", "QLT-2": "QUALITY", "DAT-1": "DATA", "OPS-1": "OPERATIONS", "OPS-2": "OPERATIONS"}
RESTS_ON = {"OPS-1": LEVEL5_CHECKS[:1], "OPS-2": LEVEL5_CHECKS[1:], "DAT-1": DATA_CHECKS}


def pause_s(tried: int) -> int:
    """How long after the n-th try that established nothing the next expensive look may begin: 1, 2, 4 minutes and so on, at most an hour."""
    return min(60 << min(tried - 1, 6), 3600)


def gate_suites() -> dict[str, str]:
    """{suite id: digest} of these judgements as this code makes them, for the versions in force (CurrentVersions.suites)."""
    code = record_digest({Path(str(m)).name: bytes_digest(Path(str(m)).read_bytes()) for m in (
        m.__file__ for m in (attack, bundle, code_scan, deploy_verifier, embedded, licence_texts, licensing, operations, router, scanners, targets, trust))} | {
            "judge": bytes_digest(Path(__file__).read_bytes()),
            "policies": bytes_digest(resources.files("asmh.core").joinpath("contracts/approved-policies.json").read_bytes())})
    return {SUITE + i: record_digest({"item": i, "code": code}) for i in GATE}


def security_inputs(manifest: Mapping[str, Any], risky: Iterable[str], asked: str) -> str:
    """The digest by which the plane finds the answer of SEC-1 and QLT-2 again. `asked`: the digest of its own answer for SEC-2: another one is asked about again."""
    return record_digest([manifest, sorted(risky), asked])


class _Failed(Exception):
    """(outcome, why)."""


class ReleaseJudge:
    """`owner`: the register of signers. `policy`, `dependency_policy`: the approved trust and dependency policies; `profile`: the project's
    licence profile. `environment()`: the digest of the verification environment in force. `clock()`: the time now, with its zone."""

    def __init__(self, *, producer: Any, owner: Any, records: Any, policy: Mapping[str, Any], dependency_policy: Mapping[str, Any], profile: str,
                 environment: Callable[[], str], policy_bundle: Mapping[str, str], clock: Callable[[], datetime], version: str = "1",
                 attack: Callable[..., code_scan.Scan] = attack.attack):
        self.producer, self.owner, self.records, self.policy = producer, owner, records, policy
        self.dependency_policy, self.profile, self.environment, self.clock = dependency_policy, profile, environment, clock
        self.policy_bundle, self.version, self.attack = dict(policy_bundle), version, attack

    def supply_chain(self, *, manifest: Mapping[str, Any], trust_record: Mapping[str, Any], trust_version: int, envelopes: Mapping[str, Mapping[str, Any]],
                     reports: Mapping[str, str], file: bytes, admitted: Iterable[Iterable[str]], copied: Mapping[str, Any], inputs: str) -> list[dict[str, Any]]:
        """`copied`: what MergeLicences.copied says of the source, or {"open": why it cannot be said now}. `envelopes`: {reference: signed statement}; `reports`: {digest of a file: reference of its newest vulnerability report};
        `admitted`: (name, version, sha256) of every package that is admitted for the product now."""
        order, failed = deploy_verifier.CHECKS, dict[str, tuple[str, str]]()
        at = ["SUP-1"]                                          # the item the statement that is read now belongs to

        def step(name: str, holds: Callable[[], str | None]) -> None:
            at[0] = "SUP-1" if order.index(name) < order.index("sbom.record") else "SUP-2"
            if why := holds():
                raise _Failed("UNVERIFIABLE" if name in ("vulnerabilities.fresh", "vulnerabilities.rated") else "FAIL", f"{name}: {why}")

        def judged(look: Callable[[], None]) -> None:
            try:
                look()
            except _Failed as e:
                failed.setdefault(at[0], (e.args[0], e.args[1]))
            except (PolicyDenied, ValidationError) as e:
                failed.setdefault(at[0], ("FAIL", f"{type(e).__name__}: {e.detail}"))
            except AsmhError as e:
                failed.setdefault(at[0], ("UNVERIFIABLE", f"{LATER}{type(e).__name__}: {e.detail}"))
            except (KeyError, TypeError, ValueError, IndexError, StopIteration) as e:
                failed.setdefault(at[0], ("FAIL", f"a statement is malformed: {type(e).__name__}: {e}"))

        def statements() -> None:
            approved = trust.verified_trust(trust_record, manifest["project_id"], trust_version, owner=self.owner, policy=self.policy)
            signed_checks(manifest, approved, self.policy, self.records, lambda ref: envelopes[ref], lambda a: reports[a["digest"]], self.clock(), STAGING, step)

        def contents() -> None:
            (a,) = manifest["artifacts"]
            with workdirs.held("release-judge") as work:
                r = bundle.opened(file, a["digest"], Path(work) / "release")
                about = (r.about["project_id"], r.about["source_commit"], r.about["source_tree"])
                if about != (manifest["project_id"], manifest["source_commit"], manifest["source_tree"]):
                    raise _Failed("FAIL", f"the file is of {about}")
                known = {tuple(x) for x in admitted}
                if stray := [f"{d['name']} {d['version']}" for d in r.about["dependencies"] if (d["name"], d["version"], d["sha256"]) not in known]:
                    raise _Failed("UNVERIFIABLE", f"not shown to be admitted now: {', '.join(stray[:10])}")
                if "open" in copied:
                    raise _Failed("UNVERIFIABLE", f"{LATER}{copied['open']}")
                if copied["compared"] < len(r.about["dependencies"]):
                    raise _Failed("UNVERIFIABLE", f"the source was compared with {copied['compared']} works, and the release has more packages than that")
                if why := licensing.licence_refusal(r, policy=self.dependency_policy, profile=self.profile, copied=[licensing.Copy.of(c) for c in copied["found"]]):
                    raise _Failed("FAIL", why)
        judged(statements)
        if "SUP-1" in failed:
            failed["SUP-2"] = ("UNVERIFIABLE", "the SBOM and the report are not read behind a statement that does not hold (SUP-1)")
        at[0] = "SUP-2"
        judged(contents)
        return [self._signed(manifest, i, *failed.get(i, ("PASS", "")), inputs) for i in ("SUP-1", "SUP-2")]

    def security(self, *, manifest: Mapping[str, Any], file: bytes, adversarial: Mapping[str, Any], inputs: str) -> list[dict[str, Any]]:
        """`adversarial`: the answer of SEC-2 about this commit, {"outcome", "said"}, and `signed_in`: which interfaces need a sign-in by the approved
        design, the requirements and the threat model (asmh/verify/signed_in.py). The attack covers none of them, whatever it saw (CR-0132 point 3)."""
        found = code_scan.Scan()
        items = {"SEC-1": lambda: found.findings, "QLT-2": lambda: found.defects}
        try:
            with workdirs.held("release-judge") as work:
                r = bundle.opened(file, manifest["artifacts"][0]["digest"], Path(work) / "release")
                if (r.about["project_id"], r.about["source_commit"]) != (manifest["project_id"], manifest["source_commit"]):
                    raise ValidationError("the file is of another project or commit")
                found = code_scan.scan(r)
                quality = ("FAIL", "; ".join(found.defects[:20])) if found.defects else self._answered([], found)
                shown = adversarial["outcome"] if adversarial["outcome"] in OUTCOMES else "UNVERIFIABLE"
                quality = (max(quality[0], shown, key=OUTCOMES.index), f"mutation threshold: SEC-2 is {shown}: {adversarial['said']}"[:700] + f"; static analysis: {quality[0]}: {quality[1]}")
                hit = self.attack(manifest["artifacts"][0]["digest"], file, r.runtime, project_id=manifest["project_id"])
        except AsmhError as e:
            wrong = isinstance(e, ValidationError)
            said = (("FAIL" if wrong else "UNVERIFIABLE"), f"{'' if wrong else LATER}{type(e).__name__}: {e.detail}")
            return [self._signed(manifest, i, *said, inputs) for i in items]
        entry = [f"NOT attacked, for it needs a sign-in or that is not established: {x}" for x in adversarial["signed_in"]]
        both = code_scan.Scan([*found.findings, *hit.findings], [], [*found.open, *entry, *hit.open], [*hit.noted, *found.noted], {**found.tools, **hit.tools})
        return [self._signed(manifest, "SEC-1", *self._answered(both.findings, both), inputs), self._signed(manifest, "QLT-2", *quality, inputs)]

    @staticmethod
    def _answered(against: list[str], s: code_scan.Scan) -> tuple[str, str]:
        if against:
            return "FAIL", "; ".join(against[:20])
        if s.open:
            return "UNVERIFIABLE", "no answer for: " + "; ".join(s.open[:20])
        return "PASS", f"by {', '.join(f'{k} {v}' for k, v in sorted(s.tools.items()))}; not blocking: {'; '.join(s.noted[:20]) or 'nothing'}"

    def staging(self, *, manifest: Mapping[str, Any], envelopes: Iterable[Mapping[str, Any]], inputs: str) -> list[dict[str, Any]]:
        """`envelopes`: every level 5 record of the release's commit that is not revoked."""
        digests = {a["digest"] for a in manifest["artifacts"]}
        found = [self.records.verify_evidence(e) for e in envelopes]
        mine = [v.record for v in found if v.key_project == v.record["project_id"] == manifest["project_id"] and v.record["scope"] == "STAGING_LEVEL5"
                and v.record["subject"]["source_commit"] == manifest["source_commit"] and digests <= set(v.record["subject"]["artifact_digests"])]
        out = []
        for item, checks in RESTS_ON.items():
            if item == "DAT-1" and manifest["changes_data"] is False:
                continue                                        # the rehearsal fails a release that says so and changes them (staging.py)
            seen, outcome = [], "PASS"
            for c in checks:
                last = max((r for r in mine if r["test_suite"]["suite_id"] == LEVEL5_SUITE + c), key=lambda r: (r["created_at"], r["id"]), default=None)
                got = "has no record" if last is None else f"is {last['result']['outcome']} in {last['id']}"
                seen.append(f"{c} {got}")
                said = "UNVERIFIABLE" if last is None else last["result"]["outcome"]
                outcome = said if outcome == "PASS" or said == "FAIL" else outcome
            out.append(self._signed(manifest, item, outcome, "; ".join(seen), inputs))
        return out

    def _signed(self, m: Mapping[str, Any], item: str, outcome: str, said: str, inputs: str) -> dict[str, Any]:
        log = canonical_json({"item": item, "outcome": outcome, "said": said, "inputs": inputs})
        return signer(self.producer).produce({
            "id": new_id("evd"), "version": 1, "project_id": m["project_id"], "data_class": "EVIDENCE_AUDIT",
            "created_at": self.clock().strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z", "created_by": {"id": VERIFIER, "kind": "service"}, "scope": "GATE_ITEM",
            "subject": {"source_commit": m["source_commit"], "artifact_digests": sorted({a["digest"] for a in m["artifacts"]} | {tree_digest(m["source_tree"])}),
                        "gate_item": {"gate": GATE[item], "item": item}},
            "test_suite": {"tier": 2, "suite_id": SUITE + item, "digest": gate_suites()[SUITE + item]}, "environment_digest": self.environment(),
            "policy_bundle": self.policy_bundle, "verifier": {"kind": "service", "identity": VERIFIER, "version": self.version}, "execution_profile": "static",
            "level": 1, "result": {"outcome": outcome, "details": f"{inputs} {said}".strip()[:2000], "logs_digest": bytes_digest(log), "gaps": []},
            "observation": {"channel": "CONTROLLER_OBSERVED", "integrity": "NONE"}})


class ReleaseGateEvidence:
    """The plane's side. `judge`: a ReleaseJudge, or the call that reaches it. `envelope(ref)`, `file(digest)`: the plane's store.
    `evidence(project id)`: its evidence store. `admitted(manifest)`: (name, version, sha256) of the packages whose admission holds now
    (DependencyController.current of each admission that the commit lists). `copied(source tree)`: asmh.release.merge_licences MergeLicences.copied.
     `current(view, release id)`: the versions in force.
    `adversarial(manifest)`: what stands for SEC-2 of the release now, {"outcome", "said", "risky": merged tasks of high risk, "of": what it rests on}, with
    "signed_in" (security, above) and "threat", the threat models it was read from, and "review", the signed security review that no sign-in is needed, or {};
    None while the whole product was not verified at the commit: SEC-1 and QLT-2 wait for that, because QLT-2 refers to it."""

    def __init__(self, engine: Any, *, judge: Any, envelope: Callable[[str], Mapping[str, Any]], file: Callable[[str], bytes], evidence: Callable[[str], Any],
                 admitted: Callable[[Mapping[str, Any]], Iterable[tuple[str, str, str]]], copied: Callable[[str], Mapping[str, Any]],
                 current: Callable[[Any, str], Any],
                 adversarial: Callable[[Mapping[str, Any]], Mapping[str, Any] | None], clock: Callable[[], datetime] | None = None):
        self.clock = clock or judge.clock
        self.engine, self.judge, self.envelope, self.file, self.evidence = engine, judge, envelope, file, evidence
        self.admitted, self.copied, self.current, self.adversarial = admitted, copied, current, adversarial

    def supply_chain(self, release_id: str) -> None:
        with self.engine.store.read() as u:
            view = ReadView(u)
            m, now = manifest_record(view, release_id), self.current(view, release_id)
            p = view.projection(f"record:{trust.RECORD}", m["project_id"])
            reports = {a["digest"]: build.newest_report(view, release_id, a) for a in m["artifacts"]}
        admitted = sorted(self.admitted(m))
        record, version = (thaw(p.data), p.version) if p is not None else ({}, 0)
        try:
            copied = dict(self.copied(m["source_tree"]))
        except AsmhError as e:
            copied = {"open": e.detail}
        inputs = record_digest([m, record, reports, [list(x) for x in admitted], self.judge.profile, copied])
        if self._held(m, now, ("SUP-1", "SUP-2"), inputs):
            return
        refs = {r for a in m["artifacts"] for r in (a["signature_ref"], a["provenance_ref"], a["sbom_ref"])} | set(reports.values())
        self._keep(m, self.judge.supply_chain(manifest=m, trust_record=record, trust_version=version, envelopes={r: self.envelope(r) for r in sorted(refs)},
                                              reports=reports, file=self.file(m["artifacts"][0]["digest"]), admitted=admitted, copied=copied,
                                              inputs=inputs))

    def security(self, release_id: str) -> None:
        with self.engine.store.read() as u:
            view = ReadView(u)
            m, now = manifest_record(view, release_id), self.current(view, release_id)
        found = self.adversarial(m)
        if found is None:
            return
        inputs = security_inputs(m, found["risky"], record_digest({"outcome": found["outcome"], "of": found["of"]}))
        if not self._held(m, now, ("SEC-1", "QLT-2"), inputs, open_too=True):
            self._keep(m, self.judge.security(manifest=m, file=self.file(m["artifacts"][0]["digest"]), adversarial=found, inputs=inputs))

    def staging(self, release_id: str) -> None:
        with self.engine.store.read() as u:
            view = ReadView(u)
            m, now = manifest_record(view, release_id), self.current(view, release_id)
        store = self.evidence(m["project_id"])
        revoked = store.revoked_ids()
        found = [r["id"] for r in store.by_subject({"scope": "STAGING_LEVEL5", "subject": {"source_commit": m["source_commit"]}}) if r["id"] not in revoked]
        inputs = record_digest([m, sorted(found)])
        if not self._held(m, now, [i for i in RESTS_ON if i != "DAT-1" or m["changes_data"] is not False], inputs):
            self._keep(m, self.judge.staging(manifest=m, envelopes=[store.envelope(i) for i in found], inputs=inputs))

    def _held(self, m: Mapping[str, Any], current: Any, items: Iterable[str], inputs: str, open_too: bool = False) -> bool:
        """Whether every item was judged on exactly this already, by the versions of now, with an answer. `open_too`: an open one that says what
        about the release has no answer stands as well; the same look would end the same. One that could not be established is asked again after a pause.
        After an open answer to another question an older one is given again: the gate reads the last."""
        store, digests = self.evidence(m["project_id"]), {a["digest"] for a in m["artifacts"]}
        revoked = store.revoked_ids()

        def held(item: str) -> bool:
            every = [r for r in store.by_subject({"scope": "GATE_ITEM", "subject": {"gate_item": {"gate": GATE[item], "item": item}}})
                     if r["id"] not in revoked and digests <= set(r["subject"]["artifact_digests"]) and not deploy_verifier.stale_reasons(r, current)]
            mine = [r for r in every if r["result"]["details"].startswith(inputs)]
            since = max((r["created_at"] for r in every if r["result"]["outcome"] == "UNVERIFIABLE" and r not in mine), default="")
            if any((r["result"]["outcome"] != "UNVERIFIABLE" or open_too and LATER not in r["result"]["details"]) and r["created_at"] > since for r in mine):
                return True
            tried = [r["created_at"] for r in mine if LATER in r["result"]["details"]]
            return open_too and bool(tried) and 0 <= (self.clock() - datetime.fromisoformat(max(tried))).total_seconds() < pause_s(len(tried))
        return all([held(i) for i in items])

    def _keep(self, m: Mapping[str, Any], envelopes: Iterable[Mapping[str, Any]]) -> None:
        store = self.evidence(m["project_id"])
        for e in envelopes:
            store.append_evidence(e)


class ServiceJudge:
    """A :class:`ReleaseJudge` that asks the verification controller's service, which computes and signs (asmh/verify/controller_release_gates.py).
    `publish`: asmh.verify RemotePublisher.publish_gate with the project's repository and environment; it stores what the service signed."""

    def __init__(self, publish: Callable[..., Mapping[str, Any]], *, profile: str, clock: Callable[[], datetime], policy_bundle: Mapping[str, str] | None = None):
        self.publish, self.profile, self.clock, self.policy_bundle = publish, profile, clock, policy_bundle

    def _ask(self, gate: str, m: Mapping[str, Any], **about: Any) -> list[dict[str, Any]]:
        self.publish(gate=gate, commit=m["source_commit"], other=m["source_commit"], tree=m["source_tree"], task="", about={"manifest": m, **about})
        return []                                               # stored already

    def supply_chain(self, *, manifest: Mapping[str, Any], trust_record: Mapping[str, Any], trust_version: int, envelopes: Mapping[str, Mapping[str, Any]],
                     reports: Mapping[str, str], file: bytes, admitted: Iterable[Iterable[str]], copied: Mapping[str, Any], inputs: str) -> list[dict[str, Any]]:
        return self._ask("RELEASE_SUPPLY", manifest, file=file, trust=trust_record, envelopes=envelopes, reports=reports, admitted=[list(x) for x in admitted],
                         copied=copied, profile=self.profile)

    def security(self, *, manifest: Mapping[str, Any], file: bytes, adversarial: Mapping[str, Any], inputs: str) -> list[dict[str, Any]]:
        """The service finds SEC-2 itself, and what the approved requirements and design say of a sign-in; it is told of the merged tasks of high risk and
        of the threat models, which can only take a PASS away, and never of an outcome. `review`: a person's signed security review, which it checks itself."""
        return self._ask("RELEASE_SECURITY", manifest, file=file, risky=list(adversarial["risky"]), threat=adversarial["threat"], review=adversarial["review"],
                         asked=record_digest({"outcome": adversarial["outcome"], "of": adversarial["of"]}))

    def staging(self, **_: Any) -> list[dict[str, Any]]:
        return []                                               # DAT-1, OPS-1 and OPS-2 are signed with the checks they rest on (asmh.release.staging.ServiceStaging)


__all__ = ["ReleaseGateEvidence", "ReleaseJudge", "ServiceJudge", "SUITE", "gate_suites", "security_inputs"]
