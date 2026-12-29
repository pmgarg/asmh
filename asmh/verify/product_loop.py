"""Product validation inside the build loop (S1.18.2, S1.18.4 with S1.17.1; FR-VR-36, FR-VR-37; LLD C13.23, C13.24, K04).

``ProductValidation(engine, clock, services_of=..., human_roles=...)`` is the verification controller's product validation for
every project, built from committed state on each call so a restarted conductor reads the same facts:

* ``registry(pid)``: the project's :class:`RuntimeManifestRegistry` on the engine (record:runtime_manifest). The manifest is
  not a builder proposal: QA authors and ATTESTS the obligations (``attest_obligations`` by a human with the QA role) and
  registers the manifest (LLD C13.23: "QA registers a manifest for the new requirements");
* ``requirements(pid)``: the :class:`RequirementsView` from committed requirement and design records (digest = the threat
  model's requirements digest; mandatory criteria of APPROVED MANDATORY requirements; known criteria; prohibitions of those
  requirements; the CURRENT design compilation's interfaces);
* ``environment(pid)``: the controller's product runtime configuration (images, dependency service specs) as a mapping;
  sessions are current only while it is unchanged;
* ``service(pid)``: a :class:`ProductValidationService` whose sessions and defect tickets persist on the engine; the browser
  adapter runs only when the current design has a UI_VIEW interface (an API-only product needs none);
* ``merge_check(pid)``: the integration controller's ``product_validation`` check for ``merge_checks(product_validation_of=)``;
* ``validate_merge_tree(pid, host, ...)``: the MERGE_CANDIDATE session of the exact merge tree (subject = tree; compared with
  the candidate alone), run by the integration worker before it authorises; nothing is run while a CURRENT session of that tree
  exists.

* ``product_suite(pid)``: (digest of the ACTIVE manifest, digest of ``environment(pid)``) for B's CurrentVersions
  (``suites`` / ``suite_environments`` under PRODUCT_SUITE_ID; D's verification_versions(product_suite_of=));
* ``publish_cli_evidence(pid, session, candidate=, task_id=)`` (run 32, CR-0018): with ``publisher`` composed, after a
  MERGE_CANDIDATE session PASSed on the merge tree AND on the candidate alone, one signed CONTROLLER_OBSERVED CRITERION
  record per CLI-only criterion of the task, per CLI-only obligation covering it, bound to the verified candidate (the
  task's verification job), the manifest (suite PRODUCT_SUITE_ID) and the product-validation environment. Only a
  criterion whose mandatory journeys that run a declared CLI command and then check the file it wrote all PASSED counts.

``runtime_interfaces(pid)``: the runtime interface kinds of the current design. With any, a merge needs an ACTIVE manifest
bound to the current requirements (K04); the integration worker waits for QA's registration instead of refusing the request.
"""
from __future__ import annotations

import os
import subprocess
import time
from dataclasses import replace
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from asmh.arch.api import current_design_record
from asmh.core.api import AsmhError, PolicyDenied, ReadView, Unavailable, ValidationError, evaluation_of, record_digest, thaw
from asmh.verify.attempts import attempts_of, finish_attempt, recover_attempts, start_attempt
from asmh.verify.manifest import RequirementsView, RuntimeManifestRegistry, cli_observations, design_state
from asmh.verify.obligations import cli_only_criteria, cli_only_obligation
from asmh.verify.phase2_product import deciders
from asmh.verify.product_persist import product_evidence_stores
from asmh.verify.capabilities import native_library
from asmh.verify.product_runtime import BROWSER_IMAGE, ServiceSpec
from asmh.verify.product_vm import HostEngine
from asmh.verify.service import RUNNER_IMAGE, ExecutorUnavailable
from asmh.verify.product_store import ProductEvidenceStore
from asmh.verify.integration import Reason
from asmh.verify.product_validation import LIVE, ProductValidationService, Session, digest, replacement_of
from asmh.verify.qa_signers import QaSignerRegister
from asmh.verify.service import freeze
from asmh.verify.signed_evidence import PRODUCT_SUITE_ID
from asmh.verify.test_jobs import _compilation
from asmh.verify.threat_model import requirements_digest
from asmh.core.api import workdirs

# interface kinds a running product exposes (what product validation exercises; the journey act steps ui/api/cli/device)
RUNTIME_INTERFACE_KINDS = ("UI_VIEW", "API_OPERATION", "CLI_COMMAND", "JOB", "EVENT_MESSAGE", "PROTOCOL_MESSAGE",
                           "HARDWARE_INTERFACE", "DATA_PIPELINE_STAGE")


QA_PACKET_FORMAT = "asmh-qa-packet/1"


def requirements_view(view: Any, project_id: str) -> RequirementsView:
    """The registry's RequirementsView from committed records (never from the manifest)."""
    mand, known, prohib = set(), set(), []
    for p in view.projections("requirement"):
        d = p.data
        if d.get("project_id") != project_id or p.state in ("SUPERSEDED", "WITHDRAWN"):
            continue
        crit = [c for c in d.get("criteria") or [] if isinstance(c, str)]
        known.update(crit)
        if p.state == "APPROVED" and not d.get("stale") and d.get("priority") == "MANDATORY":
            mand.update(crit)
            prohib += [x.get("id") for x in d.get("prohibitions") or [] if isinstance(x, Mapping) and x.get("id")]
    comp, _why = _compilation(current_design_record(view, project_id))
    return RequirementsView(digest=requirements_digest(view, project_id), mandatory_criteria=tuple(sorted(mand)),
                            known_criteria=frozenset(known), mandatory_prohibitions=tuple(sorted(set(prohib))),
                            approved_interfaces=tuple(thaw(comp["interfaces"])) if comp else None)


def criteria_texts(view: Any, project_id: str) -> dict[str, dict]:
    """given/when/then and the requirement binding {id, version, kind, statement, quality_characteristic, target} of
    every criterion of the project's APPROVED, non-stale requirements (committed records; criterion_text_entry).
    CP22-05: the version is the one approved_requirement_versions (P07) compares the design with; Fverify-01: the
    requirement-level fields are routed too (an NFR target or a need written only in the statement)."""
    from asmh.verify.capabilities import criterion_text_entry
    from asmh.verify.quality_route import measured_by
    out = {}
    for p in view.projections("requirement"):
        d = p.data
        if d.get("project_id") != project_id or p.state != "APPROVED" or d.get("stale"):
            continue
        for c in d.get("acceptance_criteria") or []:
            if isinstance(c, Mapping) and isinstance(c.get("id"), str):
                out[c["id"]] = criterion_text_entry(c, p.entity_id, d.get("version", p.version), d, measured_by(view, project_id, d))
    return out


IMAGE_ID_TTL_S = 5.0


def docker_image_id(tag: str) -> str:
    """The content id of a local Docker image (`docker image inspect {{.Id}}`); Unavailable when it cannot be read."""
    try:
        r = subprocess.run(["docker", "image", "inspect", "-f", "{{.Id}}", tag], capture_output=True, text=True,
                           timeout=30)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise Unavailable(f"product-validation image {tag} cannot be inspected: {type(e).__name__}") from None
    if r.returncode != 0 or not r.stdout.strip():
        raise Unavailable(f"product-validation image {tag} is not available")
    return r.stdout.strip()


def product_environment(sandbox: Mapping, image: str | None, image_id: str, browser: str | None, browser_id: str | None,
                        services: Mapping[str, ServiceSpec]) -> dict:
    """The identity of a product-validation environment; ``sandbox``: its engine's own."""
    sandbox = dict(sandbox)
    return {"executor": "product-sandbox", "isolation": str(sandbox.pop("isolation", None) or "UNDECLARED"), "sandbox": sandbox, "image": image,
            "image_id": image_id, "browser_image": browser, "browser_image_id": browser_id,
            "services": {n: digest(repr(s)) for n, s in sorted(services.items())}}


class ProductValidation:
    def __init__(self, engine: Any, clock: Callable[[], str], *, services_of: Callable[[str], Mapping[str, ServiceSpec]],
                 human_roles: Callable[[str], Iterable[str]] = lambda _id: (), image: str | None = None,
                 browser_image: str = BROWSER_IMAGE, judge: Callable | None = None,
                 store_of: Callable[[str], ProductEvidenceStore | None] | None = None, workdir: Path | None = None,
                 runner: Callable | None = None, qa_signers: Callable[[], QaSignerRegister | None] = lambda: None,
                 publisher: Any = None, dependencies: Callable | None = None,
                 image_id_of: Callable[[str], str] | None = None, image_id_ttl_s: float = IMAGE_ID_TTL_S,
                 phase2: Any = None, runs_on: Any = None, remote: Any = None,
                 owner_entries: Callable[[str], list[Mapping]] = lambda _id: []):
        # CP33-IR01: the asmh.verify.product_vm engine of the product sessions; its identity ({"isolation": ...} and its pinned
        # artefacts) is part of environment(pid). None: containers of this machine, development only, never MICROVM (reviewer
        # decision, Dec 26 2026)
        # `remote`: the verification controller's service runs the sessions (asmh.verify.controller_client.RemoteProduct), and says itself where
        self.remote = remote
        self.runs_on = remote or runs_on or HostEngine()
        self._sandbox_seen: tuple[Any, dict, float] | None = None
        self.compat = None               # phase 2 library compatibility of a merge tree (asmh.sched.phase2_compat.attach)
        self.phase2 = phase2             # asmh.verify.phase2_product.Phase2Product when the deployed phase is >= 2
        self.engine, self.clock, self.services_of, self.human_roles = engine, clock, services_of, human_roles
        # checkpoint 23 full review Fverify-04: image tag -> content id (default: `docker image inspect {{.Id}}`), read
        # live and reused for at most image_id_ttl_s; an image that cannot be inspected raises Unavailable
        if not 0 <= float(image_id_ttl_s) <= 60:
            raise ValueError("image_id_ttl_s must be between 0 and 60 seconds")
        self.image_id_of = image_id_of or (docker_image_id if remote is None else remote.image_id)
        self.image_id_ttl_s = float(image_id_ttl_s)
        self._image_ids: dict[str, tuple[str, float]] = {}
        self.dependencies = dependencies   # B's DependencyController.install (section 9): the product's admitted deps
        self.publisher = publisher       # asmh.verify.signed_evidence.EvidencePublisher (CLI-only criterion evidence)
        # the owner-maintained QA signer register (protected file; QaSignerRegister.load). None: no QA key is
        # registered, so every pre-attestation is refused and the project waits for a human QA (fail closed)
        self.qa_signers = qa_signers
        self.owner_entries = owner_entries     # CR-0091: the owner's reviewer register now, by identity (who holds an owner's key)
        self._signers_outage: str | None = None
        self.image, self.browser_image, self.judge, self.store_of = image, browser_image, judge, store_of
        if store_of is None:             # S2.8.4: from phase 2 a session's evidence bundle outlives the call that made it
            self.store_of = product_evidence_stores(clock, human_roles=human_roles) if phase2 is not None else lambda _pid: None
        self.deployed: Callable[[str], bool] | None = None    # phase 4: asmh.release.api.deployed_to_staging; None: no STAGING validation
        self.workdir, self.runner = workdir, runner      # runner: ProductValidationService's sandbox seam (default: Docker)

    def _view(self, fn):
        with self.engine.store.read() as u:
            return fn(ReadView(u))

    def registry(self, project_id: str) -> RuntimeManifestRegistry:
        return RuntimeManifestRegistry(project_id, self.clock, human_roles=self.human_roles, engine=self.engine,
                                       owner_entries=lambda who: self.owner_entries(who),
                                       timing=None if self.phase2 is None else self.phase2.timing_problems(project_id))

    def requirements(self, project_id: str) -> RequirementsView:
        return replace(self._view(lambda v: requirements_view(v, project_id)), cli_checks=self.phase2 is not None)

    def runtime_interfaces(self, project_id: str) -> list[str] | None:
        """Runtime interface kinds of the CURRENT design; None when no K5 design compilation is current."""
        comp, _why = self._view(lambda v: _compilation(current_design_record(v, project_id)))
        if comp is None:
            return None
        # S2.7.4: with the TEST_HOST adapter a library is a runnable product too (phase 1 cannot run one), and a C or C++
        # numeric routine is a library function (S2.4.4; one behind an HTTP operation or a command is run through that)
        kinds = set(RUNTIME_INTERFACE_KINDS) | ({"LIBRARY_API"} if self.phase2 is not None else set())
        return sorted({i.get("kind") for i in comp.get("interfaces") or [] if i.get("kind") in kinds
                       or self.phase2 is not None and native_library(i)})

    def _browser(self, project_id: str) -> str | None:
        kinds = self.runtime_interfaces(project_id)
        if kinds is None or "UI_VIEW" in kinds:
            return self.browser_image
        # a phase 2 design describes a page as the operation that serves it, so there the manifest says whether the product has any
        ma = None if self.phase2 is None else self.registry(project_id).active(self.requirements(project_id).digest)
        return self.browser_image if ma is not None and ((ma.manifest.get("interfaces") or {}).get("pages")) else None

    def _image_id(self, tag: str) -> str:
        now = time.monotonic()
        hit = self._image_ids.get(tag)
        if hit is not None and now - hit[1] <= self.image_id_ttl_s:
            return hit[0]
        try:
            iid = self.image_id_of(tag)
        except AsmhError:
            raise
        except Exception as e:                         # noqa: BLE001 - any inspection failure is "not known"
            raise Unavailable(f"product-validation image {tag} cannot be inspected: {type(e).__name__}: {e}") from None
        if not isinstance(iid, str) or not iid.startswith("sha256:"):
            raise Unavailable(f"product-validation image {tag} has no content id ({iid!r})")
        self._image_ids[tag] = (iid, now)
        return iid

    def environment(self, project_id: str) -> dict:
        """The product-validation environment identity in force now: the sandbox the product runs in with its isolation class
        (CP33-IR01: the registered executor identity of every session), the runner and browser images by tag AND by
        content id (Fverify-04: a rebuilt image under the same tag is another environment, so CLI-only criterion
        evidence and merge sessions of the old one read STALE), and the declared services. Raises Unavailable when an
        image cannot be inspected (product_suite is then None and the merge check waits)."""
        svcs = self.services_of(project_id) or {}
        browser = self._browser(project_id)
        return {**product_environment(self._sandbox(), self.image, self._image_id(self.image or RUNNER_IMAGE), browser,
                                      self._image_id(browser) if browser else None, svcs), **self._phase2_identity(project_id)}

    def _sandbox(self) -> dict:
        """The engine's identity, compared with what is on disk at most ``image_id_ttl_s`` ago (as the image ids; every session
        compares again before it boots). Raises Unavailable when it is not usable: no session, no evidence."""
        now, seen = time.monotonic(), self._sandbox_seen
        if seen is None or seen[0] is not self.runs_on or now - seen[2] > self.image_id_ttl_s:
            try:
                ident = thaw(dict(self.runs_on.identity()))
            except ExecutorUnavailable as e:
                raise Unavailable(f"the product sandbox is not usable: {e}") from e
            self._sandbox_seen = seen = (self.runs_on, ident, now)
        return dict(seen[1])

    def _phase2_identity(self, project_id: str) -> dict:
        if self.phase2 is None:
            return {}
        ma = self.registry(project_id).active(self.requirements(project_id).digest)
        return {"phase2": self.phase2.identity(None if ma is None else ma.manifest, self.phase2.withdrawn(project_id),
                                               deciders(self.phase2.no_defects(project_id)),
                                               {} if ma is None else self.phase2.timings_in_force(project_id, ma.manifest))}

    def service(self, project_id: str, repo: Any = None) -> ProductValidationService:
        store = self.store_of(project_id) or ProductEvidenceStore(project_id, self.clock, human_roles=self.human_roles)
        return ProductValidationService(project_id, self.clock, self.registry(project_id), store,
                                        dict(self.services_of(project_id) or {}), human_roles=self.human_roles,
                                        image=self.image, browser_image=self._browser(project_id), judge=self.judge,
                                        runner=self.runner, engine=self.engine, dependencies=self.dependencies,
                                        phase2=self.phase2, runs_on=self.runs_on, remote=self.remote, repo=repo,
                                        deployed=self.deployed)

    def register_preattested(self, project_id: str, template: Mapping, preattested: Mapping, *, registrar: Mapping,
                             approved_digests: Iterable[str], protocol_digest: str,
                             operator_allowed: Callable[[str], bool], requirements_digest: str | None = None):
        """CR-0012 amendment 3: the evaluation operator registers a template that a human QA SIGNED for a slice
        (``preattested`` = {body, signature}, asmh.verify.qa_signers) for THIS project and its CURRENT requirements.
        Everything that binds is read here from committed state, never taken from the caller: the requirements (a
        ``requirements_digest`` the caller names must equal the current one, else stale), the criterion texts, and the
        project's evaluation data fixed at creation by the trial runner (its slice is the scope the attestation must
        name, its protocol digest the one the attestation and the caller must name). The signature is checked against
        the QA signer register (``qa_signers``). See RuntimeManifestRegistry.register_preattested."""
        req = self.requirements(project_id)
        if requirements_digest is not None and requirements_digest != req.digest:
            raise PolicyDenied("CR-0012 A3 item 4: the requirements digest is not the project's current one (stale)")
        proj = self._view(lambda v: v.projection("project", project_id))
        ev = dict(evaluation_of(None if proj is None else thaw(proj.data)) or {})
        if not ev.get("slice") or ev.get("protocol_digest") != protocol_digest:
            raise PolicyDenied("CR-0012 A3: the project is not an evaluation project of this protocol and slice (its "
                               "evaluation data, fixed at creation, names another protocol digest or no slice)")
        texts = self._view(lambda v: criteria_texts(v, project_id))
        return self.registry(project_id).register_preattested(template, preattested, req, registrar=registrar,
                                                              approved_digests=approved_digests,
                                                              protocol_digest=ev["protocol_digest"],
                                                              scope=ev["slice"], signers=self._register_now(),
                                                              operator_allowed=operator_allowed, criteria_texts=texts,
                                                              require_use="QUALIFIED" if ev.get("registration")
                                                              else None,
                                                              open_defect_obligations=self._open_obligations(project_id))

    def qa_packet(self, project_id: str) -> dict | None:
        """CP33-IR04: what a human QA needs to write this project's runtime manifest, from committed state: the criteria
        every obligation may name with their exact approved texts, the prohibitions a source review must judge, and the
        approved design's interfaces, with what the design makes mandatory (CLI-only criteria, durable state). None until
        the requirements are approved and a design is current (K04, CR-0018: before a design nobody can write it)."""
        req = self.requirements(project_id)
        if not req.mandatory_criteria or req.approved_interfaces is None:
            return None

        def read(v):
            rules = {x["id"]: str(x.get("rule") or "") for p in v.projections("requirement")
                     if p.data.get("project_id") == project_id and p.state == "APPROVED"
                     for x in p.data.get("prohibitions") or [] if isinstance(x, Mapping) and x.get("id")}
            return criteria_texts(v, project_id), rules
        texts, rules = self._view(read)
        interfaces = [thaw(i) for i in req.approved_interfaces]
        previous, tickets = self.registry(project_id).previous_obligations(), sorted(self._open_obligations(project_id))
        cli = set(cli_only_criteria(interfaces, phase=self.engine.deployed_phase))
        return thaw({"format": QA_PACKET_FORMAT, "project_id": project_id, "requirements_digest": req.digest,
                     "criteria": {c: texts[c] for c in sorted(set(req.mandatory_criteria) | cli) if c in texts},
                     "mandatory_criteria": sorted(req.mandatory_criteria), "cli_only_criteria": sorted(cli),
                     "prohibitions": {p: rules.get(p, "") for p in sorted(req.mandatory_prohibitions)},
                     "design_state": design_state(interfaces), "interfaces": interfaces,
                     # EV2-02: what the new manifest must keep or list as replaced; absent for a project's first one
                     **({"previous": previous} if previous else {}),
                     # VER-04: an open defect ticket is about these; a new manifest keeps or replaces them whatever their criteria are
                     **({"open_defects": tickets} if tickets else {})})

    def register_signed(self, project_id: str, manifest: Mapping, signed: Mapping, *, registrar: Mapping,
                        require_use: str | None = None, approval: Mapping | None = None):
        """CP33-IR04: register the runtime manifest a human QA signed for this project (RuntimeManifestRegistry
        .register_signed): the packet it must answer and the requirements are recomputed here from committed state, and the
        key is checked against the protected QA signer register. ``approval``: an independent QA reviewer's, when it replaces an
        obligation (CR-0091)."""
        packet = self.qa_packet(project_id)
        if packet is None:
            raise PolicyDenied("signed QA manifest refused: no approved requirements with a current design")
        return self.registry(project_id).register_signed(manifest, signed, packet, self.requirements(project_id),
                                                         registrar=registrar, signers=self._register_now(),
                                                         require_use=require_use, approval=approval,
                                                         open_defect_obligations=self._open_obligations(project_id),
                                                         outlined=self.remote is not None)

    def waiting_replacements(self, project_id: str) -> list[dict]:
        """CR-0091: the signed manifests that answer the packet in force and wait for an independent person's approval of what they
        replace."""
        reg = self.registry(project_id)
        try:
            waiting = reg.waiting_replacements(self._register_now()) if reg.open_requests() else []
        except Unavailable:                            # who approved cannot be compared now: nobody is asked again because of that
            waiting = reg.waiting_replacements(None)
        now = record_digest(self.qa_packet(project_id)) if waiting else None
        return [r for r in waiting if r["packet_digest"] == now]

    def approve_replacement(self, project_id: str, target: Mapping, owner: Mapping) -> dict:
        """The owner operation QA_REPLACEMENT / approve (``owner``: their entry in the reviewer register now)."""
        if target.get("signed") not in {r["signed_manifest"] for r in self.waiting_replacements(project_id)}:
            raise ValidationError(f"no signed QA manifest {target.get('signed')} waits for the approval of its replacements")
        return self.registry(project_id).approve_replacement(target, owner, self._register_now())

    def _open_obligations(self, project_id: str) -> set[str]:
        return self.service(project_id).open_defect_obligations()

    # ------------------------------------------------------------------ VER-04: the tickets only a person can close
    def human_needs(self, project_id: str) -> list[dict]:
        """The defect tickets that a passing session leaves for a person to close (the conductor's human dependency; the owner operation
        DEFECT_TICKET / close). `replacement`: QA's replacement of the obligation, and how it and the replaced one did there."""
        return [{"kind": "DEFECT_TICKET", "ticket": t.id, "session": s.id, "class": t.record["class"], "where": t.record.get("where"),
                 **({"replacement": dict(r)} if (r := replacement_of(s, t.record["regression_test"])) else {}),
                 "action": "the owner signs an owner operation DEFECT_TICKET / close naming the ticket, this session and a reason "
                           "(tools/reviewer_cli.py owner-operation)"}
                for t, s in self.service(project_id).closable_tickets()]

    def close_ticket(self, project_id: str, target: Mapping, principal: Mapping) -> dict:
        """Close one ticket by the owner's authenticated decision about exactly the PASS session they were shown."""
        if set(target) != {"ticket", "session", "reason"}:
            raise ValidationError("closing a defect ticket names exactly the ticket, the passing session and the reason")
        service = self.service(project_id)
        done = service.tickets.get(str(target["ticket"]))
        if done is not None and done.status == "CLOSED" and done.record.get("closed_by") == target["session"] and done.record.get(
                "close_reason") == target["reason"] and (done.record.get("closed_by_human") or {}).get("id") == principal.get("id"):
            return {"ticket": done.id, "closed_by": target["session"]}       # a crash came between the close and its record
        shown = {t.id: s.id for t, s in service.closable_tickets()}
        if shown.get(str(target["ticket"])) != target["session"]:
            raise ValidationError(f"ticket {target['ticket']} is not waiting for a decision about session {target['session']}")
        t = service.close_ticket(str(target["ticket"]), principal, str(target["reason"]))
        return {"ticket": t.id, "closed_by": t.record["closed_by"]}

    def manifest_ready(self, project_id: str) -> tuple[bool, str]:
        """An ACTIVE manifest bound to the current requirements that still meets every registration rule over the
        requirements and design in force now (run 33: registered before the design, it had no CR-0018 journey and the
        merge was authorised); otherwise (False, why): the worker waits and QA registers a new version."""
        try:
            why = self.manifest_problems(project_id)
        except Unavailable as e:
            why = [f"the QA signer register cannot be read now: {e}"]
        return (False, "; ".join(why)) if why else (True, "")

    def manifest_problems(self, project_id: str) -> list[str]:
        """:meth:`manifest_ready` for whoever would ask a person for a manifest: raises Unavailable while the register cannot
        be read, so an outage is never taken for a missing or stale manifest."""
        return self.registry(project_id).current_problems(self.requirements(project_id), signers=self._register_now())

    def _register_now(self):
        """The QA signer register as it is now. Unavailable (EV2-01) when it cannot be read: whoever asked waits, no signature
        counts meanwhile, and the outage is kept for :meth:`signers_outage`."""
        try:
            return self.qa_signers()
        except Unavailable as e:
            self._signers_outage = str(e)
            raise

    def signers_outage(self) -> str | None:
        """Why the register could not be read at any time since the last call, None if it could. Something may have been held
        back then although the register answers again: the trial takes another round instead of ending as stalled."""
        kept, self._signers_outage = self._signers_outage, None
        return kept

    def merge_check(self, project_id: str) -> Callable[[str, str], tuple]:
        def check(task_id: str, tree: str) -> tuple:
            req = self.requirements(project_id)
            try:
                why = self.registry(project_id).current_problems(req, signers=self._register_now())
            except Unavailable as e:                   # EV2-01: no key counts while the register cannot be read (WAIT)
                return False, Reason("PV_SIGNERS_UNAVAILABLE", f"K04: {e}"), None
            if why:
                return False, Reason("PV_MANIFEST_NOT_CURRENT", "K04: " + "; ".join(why)), None
            try:
                env = self.environment(project_id)
            except Unavailable as e:                   # Fverify-04: an unknown environment authorises nothing (WAIT)
                return False, Reason("PV_ENVIRONMENT_UNAVAILABLE", f"K04: {e}"), None
            ok, reason, ref = self.service(project_id).merge_check(req, env)(task_id, tree)
            if ok and self.compat is not None:         # S2.7.4 (K06): the ABI and API of a C or C++ library
                ok, reason = self.compat.merge_check(project_id, tree)
            return ok, reason, ref if ok else None
        return check

    def current_merge_session(self, project_id: str, tree: str) -> Session | None:
        try:
            env = self.environment(project_id)
        except Unavailable:
            return None                                # Fverify-04: no session is current in an unknown environment
        return self.service(project_id).current(tree, "MERGE_CANDIDATE", self.requirements(project_id), env)

    def product_suite(self, project_id: str) -> tuple[str, str] | None:
        """(ACTIVE manifest digest, product-validation environment digest) in force now; None without an ACTIVE manifest
        bound to the current requirements (then no product-validation evidence is current)."""
        ma = self.registry(project_id).active(self.requirements(project_id).digest)
        if ma is None:
            return None
        try:
            return ma.digest, digest(dict(self.environment(project_id)))
        except Unavailable:
            return None                                # Fverify-04: unknown environment: no PV evidence is current

    def product_suite_was(self, project_id: str, manifest: str) -> tuple[str, str] | None:
        """(manifest digest, environment digest in force now) of a manifest QA registered for the project, the ACTIVE one or an earlier
        one: what a verified baseline was validated with before the owner's change brought a new manifest."""
        if not any(v.digest == manifest for v in self.registry(project_id).versions()):
            return None
        try:
            return manifest, digest(dict(self.environment(project_id)))
        except Unavailable:
            return None

    def publish_cli_evidence(self, project_id: str, session: Session, *, candidate: str, task_id: str
                             ) -> tuple[list[str], list[str]]:
        """(evidence ids published or already held, reasons nothing was published for a criterion). See the module doc."""
        if self.publisher is None:
            return [], []
        if session.record.get("stage") != "MERGE_CANDIDATE" or session.verdict != "PASS":
            return [], [f"session {session.id} is {session.record.get('stage')} {session.verdict}, not a PASSing merge session"]
        alone = (session.record.get("comparisons") or {}).get("candidate_alone") or {}
        if alone.get("verdict") != "PASS":
            return [], [f"session {session.id}: the candidate alone is {alone.get('verdict')}, not PASS"]

        def read(v):
            t = v.projection("task", task_id)
            comp, _why = _compilation(current_design_record(v, project_id))
            reqs = {p.entity_id: int(p.data.get("version", 1)) for p in v.projections("requirement")
                    if p.data.get("project_id") == project_id and p.state == "APPROVED" and not p.data.get("stale")}
            return (None if t is None else thaw(t.data)), (thaw(comp) if comp else None), reqs
        task, comp, reqs = self._view(read)
        job = (task or {}).get("verification_job") if isinstance((task or {}).get("verification_job"), Mapping) else {}
        if not task or task.get("project_id") != project_id:
            return [], [f"task {task_id} is not a task of {project_id}"]
        if job.get("run_id") is None or job.get("run_id") != task.get("current_run_id") or job.get("candidate") != candidate \
                or not job.get("candidate_digest"):
            return [], [f"task {task_id}: no verification job of its current run for candidate {candidate[:12]}"]
        if comp is None:
            return [], ["no current design compilation"]
        cli = cli_only_criteria(comp.get("interfaces"), phase=self.engine.deployed_phase)
        targets = sorted(set(task.get("acceptance_criteria_refs") or ()) & cli)
        if not targets:
            return [], []
        ma = self.registry(project_id).active(self.requirements(project_id).digest)
        if ma is None or ma.digest != session.manifest_digest:
            return [], [f"session {session.id} is not bound to the ACTIVE manifest"]
        try:
            env = digest(dict(self.environment(project_id)))
        except Unavailable as e:
            return [], [f"session {session.id}: {e}"]
        if env != session.environment:
            return [], [f"session {session.id} ran in another product-validation environment"]
        published, why = self._journey_records(
            project_id, session, comp, reqs, ma, env, targets, candidate=candidate, candidate_digest=job["candidate_digest"],
            details=lambda js: (f"product validation session {session.id} (MERGE_CANDIDATE): mandatory journeys "
                                f"{js} PASS on the merge tree {session.record['binding']['artifact']} and on the "
                                f"candidate alone {candidate} (CR-0018)"))
        ids = [eid for _ob, _crit, eid in published]
        if published:
            why += self._observe(task_id, [(ob, eid) for ob, _crit, eid in published], candidate)
        return ids, why

    def _journey_records(self, project_id: str, session: Session, comp: Mapping, reqs: Mapping[str, int], ma: Any, env: str,
                         targets: Iterable[str], *, candidate: str, candidate_digest: str,
                         details: Callable[[list[str]], str]) -> tuple[list[tuple[str, str, str]], list[str]]:
        """One signed PASS record per (CLI-only obligation, criterion) of ``targets`` whose mandatory journeys that run a
        declared CLI command and then check its file all PASSED in ``session``: [(obligation, criterion, evidence id)]
        and the reasons a criterion got none. CP33-IR01: the records are published as one ``product_evidence`` attempt of the
        session, under the executor identity the session ran in. Idempotent: an earlier such attempt whose records are all
        still held (verified, not revoked, same policy bundle and verifier version) is returned instead."""
        cli = cli_only_criteria(comp.get("interfaces"), phase=self.engine.deployed_phase)
        m = ma.manifest
        ran = {(k, j.get("id")): j.get("verdict") for k in ("journeys", "checks") for j in session.record.get(k) or []}
        todo, why = [], []
        for crit in sorted(targets):
            rid = crit.partition(".")[0]
            if rid not in reqs:
                why.append(f"{crit}: its requirement has no APPROVED version")
                continue
            seen = cli_observations(m, crit, checks=self.phase2 is not None, interfaces=comp.get("interfaces"))
            js = [(k, j) for k, xs in zip(("journeys", "checks"), seen) for j in xs]
            if not js:
                why.append(f"{crit}: no mandatory journey runs a declared CLI command and then checks its file")
                continue
            failed = [j["id"] for k, j in js if ran.get((k, j["id"])) != "PASS"]
            if failed:
                why.append(f"{crit}: journeys {failed} did not PASS in session {session.id}")
                continue
            obs = sorted(o["id"] for o in comp.get("test_obligations") or []
                         if isinstance(o, Mapping) and crit in (o.get("criteria") or ()) and cli_only_obligation(o, cli))
            if not obs:
                why.append(f"{crit}: no CLI-only test obligation covers it in the current design")
                continue
            todo += [(ob, crit, {"id": rid, "version": reqs[rid], "criterion_id": crit}, details(sorted(j["id"] for _k, j in js)))
                     for ob in obs]
        if not todo:
            return [], why
        ran_as = self._session_attempt(project_id, session)
        if ran_as is None:
            return [], why + [f"session {session.id} has no executed verification attempt in the project's history: nothing is signed"]
        keys = {f"{ob}#{crit}": (ob, crit) for ob, crit, _req, _text in todo}
        held = self._held(project_id, session, candidate, keys)
        if held is not None:
            return [(*keys[k], held[k]) for k in keys], why
        recover_attempts(self.engine, project_id, kind="product_evidence", live=LIVE, clock=self.clock)
        identity = ran_as["data"]["executor"]
        aid = start_attempt(self.engine, project_id, subject={"kind": "product_evidence", "id": session.id}, run_id=None,
                            candidate=candidate, clock=self.clock)
        LIVE.add(aid)
        ids: dict[str, str] = {}
        try:
            for ob, crit, requirement, text in todo:
                ids[f"{ob}#{crit}"] = self.publisher.publish_journey(
                    requirement=requirement, candidate=candidate, candidate_digest=candidate_digest,
                    suite={"suite_id": PRODUCT_SUITE_ID, "digest": ma.digest}, environment_digest=env, obligation_id=ob,
                    logs_digest=session.record["evidence_digest"], details=text, attempt_id=aid, manifest=ma,
                    merged=session.record["binding"]["artifact"])
        except BaseException as e:
            finish_attempt(self.engine, project_id, aid, "ABORTED", clock=self.clock, reason=f"{type(e).__name__}: {e}",
                           executor=identity, evidence_ids=ids)
            raise
        finally:
            LIVE.discard(aid)
        finish_attempt(self.engine, project_id, aid, "EXECUTED", clock=self.clock, executor=identity, evidence_ids=ids,
                       outcome="PASS")
        return [(*keys[k], ids[k]) for k in keys], why

    def _session_attempt(self, project_id: str, session: Session) -> dict | None:
        """The clean EXECUTED attempt ``session`` ran as, under exactly the environment the session is bound to."""
        return next((a for a in attempts_of(self.engine, project_id) if a["id"] == session.attempt_id and not a["problems"]
                     and a["status"] == "EXECUTED" and a["data"].get("environment_digest") == session.environment
                     and (a["data"].get("product_session") or {}).get("id") == session.id), None)

    def _held(self, project_id: str, session: Session, candidate: str, keys: Mapping[str, tuple]) -> dict[str, str] | None:
        for a in reversed(attempts_of(self.engine, project_id)):
            d = a["data"]
            if a["status"] == "EXECUTED" and not a["problems"] and d.get("candidate") == candidate \
                    and d.get("subject") == {"kind": "product_evidence", "id": session.id} \
                    and set(d["evidence_ids"]) == set(keys) and all(self.publisher.holds(e) for e in d["evidence_ids"].values()):
                return dict(d["evidence_ids"])
        return None

    def publish_system_cli_evidence(self, project_id: str, *, tree: str | None, candidate: str, candidate_digest: str,
                                    criteria: Iterable[str]) -> tuple[dict[str, str], list[str]]:
        """Run 37: the CLI-only criteria of a SYSTEM verification of the integrated candidate (the merge commit of the
        latest verified baseline, whose tree is ``tree``). They have no protected test (CR-0018), so level 2 never
        observes them; their evidence is the CURRENT MERGE_CANDIDATE session of exactly that tree (same tree, ACTIVE
        manifest bound to the current requirements, same product-validation environment) in which every mandatory CLI
        journey of the criterion PASSED. One signed PASS record per (CLI-only obligation, criterion), bound to the
        integrated candidate and its digest (not to the task's candidate), so the system record and P12 read it against
        the candidate they verify. Returns ({"<obligation>#<criterion>": evidence id}, reasons a criterion has none);
        every criterion without a record is a reason (fail closed: the system run is then not PASS)."""
        targets = sorted(set(criteria))
        if not targets:
            return {}, []
        if self.publisher is None:
            return {}, [f"{c}: no evidence publisher is composed for product validation" for c in targets]
        if not tree:
            return {}, [f"{c}: the integrated candidate has no verified baseline tree (no merge session can cover it)"
                        for c in targets]
        try:
            req, envmap = self.requirements(project_id), self.environment(project_id)
        except Unavailable as e:
            return {}, [f"{c}: {e}" for c in targets]
        session = self.service(project_id).current(tree, "MERGE_CANDIDATE", req, envmap)
        if session is None:
            return {}, [f"{c}: no CURRENT MERGE_CANDIDATE product validation session of tree {tree}" for c in targets]
        if session.verdict != "PASS":
            return {}, [f"{c}: session {session.id} of tree {tree} is {session.verdict}" for c in targets]

        def read(v):
            comp, _why = _compilation(current_design_record(v, project_id))
            reqs = {p.entity_id: int(p.data.get("version", 1)) for p in v.projections("requirement")
                    if p.data.get("project_id") == project_id and p.state == "APPROVED" and not p.data.get("stale")}
            return (thaw(comp) if comp else None), reqs
        comp, reqs = self._view(read)
        if comp is None:
            return {}, ["no current design compilation"]
        ma = self.registry(project_id).active(req.digest)
        if ma is None or ma.digest != session.manifest_digest:
            return {}, [f"session {session.id} is not bound to the ACTIVE manifest"]
        env = digest(dict(envmap))
        if env != session.environment:
            return {}, [f"session {session.id} ran in another product-validation environment"]
        cli = cli_only_criteria(comp.get("interfaces"), phase=self.engine.deployed_phase)
        why = [f"{c}: not a CLI-only criterion of the current design" for c in targets if c not in cli]
        published, more = self._journey_records(
            project_id, session, comp, reqs, ma, env, [c for c in targets if c in cli], candidate=candidate,
            candidate_digest=candidate_digest,
            details=lambda js: (f"product validation session {session.id} (MERGE_CANDIDATE) of tree {tree}: mandatory "
                                f"journeys {js} PASS; system verification of the integrated candidate {candidate} "
                                "(run 37, CR-0018)"))
        return {f"{ob}#{crit}": eid for ob, crit, eid in published}, why + more

    def _observe(self, task_id: str, pairs: list[tuple[str, str]], candidate: str) -> list[str]:
        """Run 36: the trace maintainer links ``implements`` only from a controller observation of an obligation, so each
        CLI-only record gets one in the task's obligation set (the set the controller recorded for its run; T12 has
        already decided, and the entries are of CLI-only obligations, which are never in a build task's expected set).
        CONTROLLER_OBSERVED PASS of the verified candidate, default launch; idempotent per evidence id. A task without
        a controller-recorded obligation set gets none (fail closed: no implements link)."""
        from asmh.verify.jobs import CONTROLLER
        p = self._view(lambda v: v.projection("task", task_id))
        os_ = thaw((p.data if p is not None else {}).get("obligation_set"))
        # checkpoint 30 cold review C1 (finding 5, equivalent): the controller's OWN set (obligation_set_problem, as
        # the T12 guard). Was: `by` alone, so a foreign set was rewritten here under the controller's identity and the
        # controller's write took it over (ReadView.field_writer then named the controller)
        from asmh.thread.api import obligation_set_problem
        why = self._view(lambda v: obligation_set_problem(v, task_id))
        if not isinstance(os_, dict) or os_.get("by") != CONTROLLER["id"] or why:
            return [f"task {task_id} has no obligation set recorded by the verification controller: CLI-only evidence "
                    f"is not observed{f' ({why})' if why else ''}"]
        seen = {o.get("evidence_id") for o in os_.get("observed") or [] if isinstance(o, Mapping)}
        new = [{"obligation_id": ob, "evidence_id": eid, "outcome": "PASS", "current": True,
                "channel": "CONTROLLER_OBSERVED", "candidate": candidate} for ob, eid in pairs if eid not in seen]
        if new:
            os_["observed"] = list(os_.get("observed") or []) + new
            self.engine.record_data("task", task_id, {"obligation_set": os_}, expected_version=p.version,
                                    project_id=p.data["project_id"], actor=dict(CONTROLLER),
                                    note=f"product validation: CLI-only journeys observed for {[o['obligation_id'] for o in new]}")
        return []

    def awaiting_review(self, project_id: str, session: Session) -> list[str]:
        """Run 39: the human judged-review approvals (source review, CR-0017) that ``session`` ended without and that are
        still REQUESTED: while any is, a non-PASS session waits for the human instead of refusing the merge."""
        if session.verdict == "PASS" and self.compat is not None:      # K06: UNKNOWN waits for the architect
            return self.compat.pending(project_id, (session.record.get("binding") or {}).get("artifact"))
        if session.verdict == "PASS" or not session.judged_pending:
            return []
        live = getattr(self.judge, "live_requests", None)
        return sorted(set(session.judged_pending) & set(live(project_id))) if callable(live) else []

    def prohibition_review(self, task_id: str, tree: str) -> str | None:
        """Phase 1 ``constraint_graph_of(task_id, tree)`` for merge_checks (P13/FR-RQ-09 as CR-0017 decides it until
        phase 4: a specification prohibition is checked by a human judged review of the source). None when the task's
        requirements carry no prohibition, or when, for every prohibition, the CURRENT MERGE_CANDIDATE session of exactly
        this merge tree ran a mandatory JUDGED source review naming it as a critical item and every such check PASSED (the
        human's verdict is bound to that tree's snapshot by asmh.verify.judged_review). Otherwise the reason: "FAIL: ..."
        when such a check FAILED or a prohibition has no such check in the ACTIVE manifest, else
        "AWAITING_HUMAN_REVIEW: ..." (no current session of the tree, or the review undecided)."""
        def read(v):
            t = v.projection("task", task_id)
            if t is None:
                return None, []
            d = thaw(t.data)
            out = []
            for r in d.get("requirement_refs") or []:
                p = v.projection("requirement", r.get("id")) if isinstance(r, Mapping) else None
                if p is not None:
                    out += [x["id"] for x in p.data.get("prohibitions") or [] if isinstance(x, Mapping) and x.get("id")]
            return d.get("project_id"), sorted(set(out))
        pid, prohibitions = self._view(read)
        if not prohibitions:
            return None
        req, env = self.requirements(pid), self.environment(pid)
        ma = self.registry(pid).active(req.digest)
        if ma is None:
            return "AWAITING_HUMAN_REVIEW: no ACTIVE runtime manifest bound to the current requirements (CR-0017)"
        checks = {p: sorted(str(j.get("id")) for j in list(ma.manifest.get("checks") or []) + list(ma.manifest.get("journeys") or [])
                            if isinstance(j, Mapping) and j.get("mandatory", True)
                            and (j.get("oracle") or {}).get("type") == "JUDGED"
                            and any(isinstance(a, Mapping) and a.get("op") == "source" for a in j.get("corroborate") or [])
                            and any(isinstance(i, Mapping) and i.get("critical") and i.get("prohibition") == p
                                    for i in (j.get("oracle") or {}).get("checklist") or []))
                  for p in prohibitions}
        none = sorted(p for p, ids in checks.items() if not ids)
        if none:
            return f"FAIL: prohibitions {none} have no mandatory judged source review in the ACTIVE manifest (CR-0017)"
        s = self.service(pid).current(tree, "MERGE_CANDIDATE", req, env)
        if s is None:
            return f"AWAITING_HUMAN_REVIEW: no CURRENT MERGE_CANDIDATE session of tree {tree} (CR-0017)"
        got = {str(c.get("id")): c.get("verdict") for c in s.record.get("checks") or [] if isinstance(c, Mapping)}
        failed = sorted({i for ids in checks.values() for i in ids if got.get(i) == "FAIL"})
        if failed:
            return f"FAIL: judged source reviews {failed} of tree {tree} FAILED (session {s.id}, CR-0017)"
        open_ = sorted({i for ids in checks.values() for i in ids if got.get(i) != "PASS"})
        if open_:
            return (f"AWAITING_HUMAN_REVIEW: judged source reviews {open_} of tree {tree} are not PASS in session {s.id} "
                    "(a human reviewer decides; CR-0017)")
        return None

    def undecided(self, project_id: str, session: Session) -> list[str]:
        """Why nobody can say whether the product is right after this session (V-XDD-01): its reasons, when it is neither PASS nor FAIL, waits
        for no review and left no defect to repair. Running it again answers the same, so a person has to change something."""
        if session.verdict != "UNVERIFIABLE" or self.awaiting_review(project_id, session) \
                or self.service(project_id).open_mandatory_defects(session.record["binding"]["artifact"]):
            return []
        return [str(r) for r in session.record.get("reasons") or []] or ["the session gave no reason"]

    def _first(self, project_id: str, session: Session) -> bool:
        """Whether the session is the only one of its stage, tree, manifest and environment."""
        def of(s):
            return s.record["stage"], s.record["binding"]["artifact"], s.manifest_digest, s.environment
        return sum(of(s) == of(session) for s in self.service(project_id).sessions if s.executed) == 1

    def manifest_doubts(self, project_id: str) -> list[str]:
        """The reasons of the newest merge session, when it is undecided under the manifest in force: QA may answer them with another one."""
        ma = self.registry(project_id).latest_active()
        last = next((s for s in reversed(self.service(project_id).sessions) if s.record["stage"] == "MERGE_CANDIDATE"), None)
        return self.undecided(project_id, last) if last is not None and ma is not None and last.manifest_digest == ma.digest else []

    def validate_merge_tree(self, project_id: str, host: Any, *, tree: str, target_revision: str, candidate: str,
                            again: str | None = None) -> Session:
        """The MERGE_CANDIDATE session of ``tree`` (the tested merge tree of ``target_revision`` and ``candidate``). The first undecided one is
        run once more; ``again``: the undecided session the owner lets run once more."""
        s = self._merge_session(project_id, host, tree=tree, target_revision=target_revision, candidate=candidate, again=again)
        if self.undecided(project_id, s) and self._first(project_id, s):       # what passes by (a machine under load) costs nobody a question
            s = self._merge_session(project_id, host, tree=tree, target_revision=target_revision, candidate=candidate, again=s.id)
        if s.verdict == "PASS" and self.compat is not None:
            self.compat.analyse(project_id, tree=tree, target_revision=target_revision, candidate=candidate)
        return s

    def _merge_session(self, project_id: str, host: Any, *, tree: str, target_revision: str, candidate: str,
                       again: str | None = None) -> Session:
        svc, req, env = self.service(project_id, host.repo), self.requirements(project_id), self.environment(project_id)
        s = svc.current(tree, "MERGE_CANDIDATE", req, env)
        if s is not None and s.id != again and not svc.judged_review_decided(s):     # run 39: a decided source review is read anew
            return s
        # CP33-IR01: a session an earlier process ended during is ABORTED (never current) before the tree runs again
        recover_attempts(self.engine, project_id, kind="product_session", live=LIVE, clock=self.clock)
        mc = host.commit_tree(tree, [target_revision, candidate], f"prospective merge of {candidate[:12]} at "
                              f"{target_revision[:12]} (product validation)\n")
        work = Path(workdirs.make("pv", dir=self.workdir))
        try:
            snap = freeze(host.repo, mc, work / "merge")
            alone = freeze(host.repo, candidate, work / "candidate")
            return svc.validate(snap, "MERGE_CANDIDATE", req, environment=env, subject=tree, candidate_alone=alone)
        finally:
            workdirs.remove_tree(work)


__all__ = ["PRODUCT_SUITE_ID", "ProductValidation", "RUNTIME_INTERFACE_KINDS", "criteria_texts", "requirements_view"]
