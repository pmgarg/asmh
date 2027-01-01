"""Reviewer provisioning and signing CLI (review 04). Run on the owner's separate evaluation account, never by the
builder. No command accepts a key: keys live only in credential files (mode 0600) or a secret-manager mount.

  reviewer_cli.py provision --role ROLE --identity ID --credential-file PATH [--algorithm SSH-ED25519] [--person NAME]
        create a new key in PATH (never overwritten) and print the PUBLIC register entry to add to
        governance/reviewers/register.json (HMAC-SHA256 by default; SSH-ED25519 makes a new dedicated OpenSSH key
        next to PATH, so anyone can verify from the register alone). Then
        governance/reviewers/register.json. ROLE is RELEVANCE_REVIEWER, HELDOUT_TASK_AUTHOR, EVALUATION_SERVICE or
        INDEPENDENT_VERIFIER (review 05); the register refuses one identity holding separated roles and any builder
        identity
  reviewer_cli.py prepare --registry evals/registry/registry.json --task TASK --verdict V --review-author NAME
        --review-ref REF --signer ID --key-id KID --out RECORD.json
        write an unsigned review record bound to the task's current digest and admitted tests
  reviewer_cli.py sign --credential-file PATH --record RECORD.json --out SIGNED.json
        show the record, ask the owner to type the confirmation phrase on the terminal, then sign
  reviewer_cli.py verify --registry ... --register governance/reviewers/register.json --credential-file PATH
        --record SIGNED.json
        verify against the current registry and register (HMAC: the verifier needs the key)
  reviewer_cli.py revoke --register PATH --key-id KID --reason TEXT
        mark a key REVOKED in the register file
  reviewer_cli.py person --register PATH --person NAME (--identity ID | --key-id KID)
        write who holds a key into its entry, in governance/reviewers/register.json or qa-signers.json (CR-0083, CR-0091): all entries of
        ID, or the one of KID. The same human is written with the same NAME in both files; an author never approves their own work, whatever
        key they use, and a key whose entry names nobody approves no replacement and no changed requirement. It needs no key and signs
        nothing: the owner puts the changed file on the protected branch by a request of their own, and it counts from its merge
  reviewer_cli.py protocol-review --credential-file PATH --decision APPROVED|CHANGES_REQUESTED --decision-ref REF --out FILE
        [--protocol YAML] [--scope RESERVATION,usd=USD,program=PATH,model=MODEL[,SETTING=VALUE...]]...
        OWNER_APPROVER only (checkpoint 12 review E07): show the protocol digest and version, ask for the confirmation
        phrase, and write the signed asmh-protocol-review/2 record (an APPROVED review closes every open item)
  reviewer_cli.py audit-resolution --credential-file PATH --completion COMPLETION.json --decision ID
        --evidence EVIDENCE.json --outcome OPERATOR_UPHELD|OPERATOR_OVERRULED [--revalidated T1,..] --out FILE
        OWNER_APPROVER only (CR-0012 C3, review E04, re-review M06): sign the resolution of one material disagreement
        of your signed audit completion; it binds the decision version and the evidence digest of every affected
        trial (EVIDENCE.json: trial id -> digest, from the evaluation service's resolved batch)
  reviewer_cli.py audit-completion --credential-file PATH --sheet SHEET.json --out FILE
        OWNER_APPROVER only (re-review N01): the evaluation service's audit sheet for one batch, with the owner's
        verdict (AGREE or DISAGREE, material, affected trials, note) on every sampled decision and the owner's own
        audit minutes filled in; show the batch, its digests and the verdict counts, ask for the confirmation phrase
        and write the signed asmh-audit-completion/1 record (no audit is never signed as a clean audit)
  reviewer_cli.py qualification-evidence --credential-file PATH --protocol YAML --slice S --item I
        (--run-id N --artifact-id M [--repository OWNER/REPO] | --run-json RUN.json --artifact-json ART.json
         --artifact-zip ART.zip) --out FILE --report-out REPORT.json
        EVALUATION_SERVICE only (re-review CP15-03, CP16-02): generate the signed asmh-qualification-evidence/1 record
        from the item's own producer report, never from a typed verdict or a workflow's conclusion. --run-id and
        --artifact-id read the producer run, the report's artifact and its archive with `gh api` (the evaluation
        account's own gh login; no token on the command line); the archive's sha256 must be the artifact's digest
        and hold qualification-report.json. The verdict is the item's registered predicate over the report's
        observations. The report is written to --report-out for the evaluation service's evidence store.
  reviewer_cli.py source-review (--packet PACKET.json --out DECISION.json | --wait DIR) --credential-file PATH
        [--verdict "ITEM=PASS" ...] [--notes TEXT]
        CR-0017 part 2 (owner card 2026-12-16): the person's judged review of the source of a real-model trial on the
        runner. Read source.tar next to the packet, give PASS, FAIL or UNVERIFIABLE for every checklist item (asked
        on the terminal when --verdict is not given), type the confirmation phrase, and the decision is signed with
        your own INDEPENDENT_VERIFIER or OWNER_APPROVER key and written to DECISION.json (the trial reads it there).
        --wait DIR (the runner's review folder, default ~/asmh-source-reviews): start it when the run starts; it waits
        (up to 90 minutes) for the run's first undecided packet, unpacks source.tar into a new folder, which it names, for you
        to read, then asks for the verdicts and writes <packet dir>/decision.json
        Checkpoint 24 CP23-05: run it on your own signing machine against a COPY of the packet folder (packet.json
        and source.tar), never on a runner: --wait only where that folder is synced to your machine.
        Checkpoint 22 FEVALS-01: source.tar must be the packet's archive (sha256) and hash to the packet's git tree
        (every tracked file, byte for byte) before it is unpacked, listed or signed for; otherwise refused.
  reviewer_cli.py approval-review --packet PACKET.json --out DECISION.json --credential-file PATH
        [--verdict APPROVE|DENY] [--acknowledge ID ...] [--notes TEXT] [--statement JSON]
        your decision of one approval a real-model trial waits for (asmh.evals.approval_review): the packet's approval and
        the content under review are printed, then the verdict and the confirmation phrase are asked for. Run it on your
        own machine on a copy of packet.json, then copy only DECISION.json back beside the packet on the runner. An
        approval of the role owner needs your OWNER_APPROVER key, one of the role reviewer also takes INDEPENDENT_VERIFIER;
        one of the role security_approver (a dependency that needs a decision, CR-0079) needs a SECURITY_APPROVER key.
        Some packets take a statement: a regression scenario --verdict ACCEPT with --statement '{"reason": "...", "criterion":
        "...", "obligation_id": "..."}' (one of the packet's bindings), or REJECT, SPEC_GAP or NOT_A_DEFECT with a reason; the environments
        STATE with '{"environments": [...]}'; an escalation you denied REOPEN with a reason
  reviewer_cli.py source-review-verify --packet PACKET.json --decision DECISION.json [--register PATH]
        check a signed source review against its packet and the reviewer register (default
        governance/reviewers/register.json): prints the reviewer and verdicts; non-zero exit when it does not verify
  reviewer_cli.py test-review --packet PACKET.json --out DECISION.json --credential-file PATH
        [--verdict "HANDLE=APPROVE" ...] [--notes TEXT]
        CR-0024 condition 7 (owner card 2026-12-17): the consolidated human review of the protected tests a candidate
        relies on at qualification. Each test's criterion and body are shown; give APPROVE or DENY for every test
        (asked on the terminal when --verdict is not given), type the confirmation phrase, and the decision is signed
        with your own INDEPENDENT_VERIFIER or OWNER_APPROVER key and written to DECISION.json
  reviewer_cli.py test-review-verify --packet PACKET.json --decision DECISION.json [--register PATH]
        check a signed test review against its packet and the reviewer register

  reviewer_cli.py research-catalog --packet PACKET.json --catalog CATALOG.yaml --out catalog.json --credential-file PATH
        OWNER_APPROVER only (S2.3.1, FR-RS-04): the web sources research of a project may use, {catalog: {organisation:
        {quality, domains, current_version?, version_pattern?}}, extra_allow?: [host], approved_stack?: [name],
        experiment_budget?: {tokens, cost_usd, wall_seconds}, requirement_tags?: {requirement id: [NOVEL_ALGORITHM or MAJOR]}}
        (no experiment runs without a budget; a tag asks for deeper research, the packet lists the requirements). It replaces the catalogue the
        packet shows (<decision dir>/<project>/research/packet.json); an empty catalogue closes the web
  reviewer_cli.py research-depth --packet PACKET.json --task TASK_ID --level N --out depth.json --credential-file PATH
        OWNER_APPROVER only (S2.3.1, LLD C09.1): the research depth of one task. A level below the rule result is
        applied only after a reviewer has granted the REVIEW the plane then asks for

  reviewer_cli.py slice-review --archive DIR --verdict ACCEPTED|REJECTED --notes TEXT --minutes N --credential-file PATH
        OWNER_APPROVER only (S2.7.6, AT-FR-EV-19): the human review of a research-to-code slice, written into the archive
  reviewer_cli.py claim-check --packet PACKET.json --job JOB_ID --verdict PASS|FAIL --rationale TEXT --out d.json --credential-file PATH
        OWNER_APPROVER only (SR-12): the person's decision on a claim check, over the claims, quotes and verdicts shown
  reviewer_cli.py requirement-review --packet PACKET.json --out DECISION.json --credential-file PATH
        [--verdict "ITEM=VERDICT:EVIDENCE" ...] [--notes TEXT] [--withdraw REQ_ID ...]
        [--security "REQ_ID=yes|no:REASON" ...]
        Checkpoint 23 fix wave Fruntime-01 (C06.7, FR-RQ-13): the person's REQUIREMENT_REVIEW of a project's submitted
        requirement set (the packet the controller writes to <review dir>/<project>/<review id>/packet.json). Each
        requirement is shown; give PASS, FAIL or UNVERIFIABLE AND the evidence for every item (each requirement x the
        eight 29148 characteristics, plus SET:complete and SET:consistent), asked on the terminal when --verdict is not
        given; type the confirmation phrase; the decision is signed with your own INDEPENDENT_VERIFIER or
        OWNER_APPROVER key. Write it as decision.json next to the packet: the controller verifies it against the
        reviewer register and records it as a HUMAN review by you (never a stand-in). FAIL/UNVERIFIABLE send the
        defective requirements back for revision. The packet shows what an agent proposes to withdraw; only OWNER_APPROVER answers it:
        --withdraw accepts, signing without it refuses. --withdraw REQ_ID (OWNER_APPROVER only) takes a requirement out of the
        set for good instead (an invented feature, a duplicate): give it a FAIL on one of its own items, such as
        REQ_ID:necessary, and judge the SET items as the set will be without it. You also sign for each requirement whether it is
        security-relevant (CR-0084): the packet proposes an answer from words and misses some, so a no counts only when you
        give it with your own reason (asked on the terminal, or --security); no answer counts as yes
  reviewer_cli.py stakeholder-map --packet MAP-PACKET.json --out FILE --credential-file PATH
        Fruntime-01: OWNER_APPROVER only. Confirm the project's stakeholder map (every class CONSULTED, SIMULATED or
        NOT_APPLICABLE, C06.7) shown from the packet (<review dir>/<project>/stakeholder-map-packet.json); write it as
        stakeholder-map.json there
  reviewer_cli.py sign-again --signed DECISION.json --out FILE --credential-file PATH
        after your key was revoked: your own signed requirement review or stakeholder map (the plane keeps the file beside its packet as
        ...json.ingested-*), shown and signed again word for word with your new registered key. Place FILE as decision.json or
        stakeholder-map.json in that folder; it changes no decision
  reviewer_cli.py requirement-review-verify --packet PACKET.json --decision DECISION.json [--register PATH]
        check a signed requirement review against its packet and the reviewer register

  reviewer_cli.py reconcile --state DIR --reason TEXT --credential-file PATH [--lost-process-charged-usd USD]
        [--out FILE]
        Checkpoint 21 cold review 2 N2-08: the owner's signed reconciliation of a kept real-model trial on the runner
        (DIR: its state directory). Reads the trial's identity record (with the runner's trial-state key) and the
        change a refused resume met (DIR/reconciliation-request.json, checked against the record), shows every changed
        field (old -> new) and the lost process's charge (its full allowance unless --lost-process-charged-usd lowers
        it), asks for the confirmation phrase, and signs with your own OWNER_APPROVER key (cold review 3 N3-04: the
        owner's role only; an INDEPENDENT_VERIFIER key is refused) into DIR/reconciliation.json (default; never
        overwritten). The resume verifies it against the reviewer register of the PROTECTED governance ref (the
        workflow's $ASMH_REVIEWER_REGISTER, never the dispatched checkout's) and the exact identity record: it applies
        once, to this generation only. The key must be registered ACTIVE on governance/phase1-controls

  reviewer_cli.py archive-op --request REQUEST.json --reason TEXT --ref REF --credential-file PATH --out FILE
        Checkpoint 22 CP22-04: OWNER_APPROVER only. Sign the REQUEST a dry run of tools/replay_checks.py printed (first
        bootstrap, inventory adoption or baseline, archive or key retirement, root migration): bound to the runner,
        archive root, the runner's current inventory and witness bytes and the listed archives; valid 24 h at most and
        once. The runner verifies it against the governance ref's reviewer register

  reviewer_cli.py allow-skip --product PRODUCT.json --basis BASIS.json --test SUITE::NAME --file PATH [--repo DIR] --reason TEXT --why-not-mandatory TEXT --days N
                             --credential-file PATH --out FILE
        CR-0080: OWNER_APPROVER or INDEPENDENT_VERIFIER. Allow one named, nonmandatory test of a library's own suite to skip itself, for this version
        of its file and this product configuration, at most 90 days (asmh.verify.allowed_skips). The skip never counts as passed.
  reviewer_cli.py heldout-approve --request REQUEST.json --days N --reason TEXT --ref REF --credential-file PATH --out FILE
  reviewer_cli.py heldout-revoke --approval APPROVAL.json --reason TEXT --ref REF --credential-file PATH --out FILE
  reviewer_cli.py heldout-result --aggregate AGGREGATE.json --approval APPROVAL.json --credential-file PATH --out FILE
        CR-0073 (FR-VR-19): OWNER_APPROVER only. Approve a held-out verifier suite (identity, digest and counts) for one
        exact verifier version, revoke an approval, or sign the aggregate counts of a run (asmh.evals.heldout_approval)

  reviewer_cli.py archive-checkpoint --request REQUEST.json --generation N [--max-tail K] --reason TEXT --ref REF
        --checkpoints GOVERNANCE-CHECKPOINTS.json --register GOVERNANCE-REGISTER.json [--reroot]
        --credential-file PATH --out FILE
        Checkpoint 23 fix wave 2 (F-EVALS-01): OWNER_APPROVER only. Sign the archive chain head REQUEST that
        `tools/replay_checks.py --checkpoint-request` printed on the runner (runner, archive root, seal key id, genesis
        and head hash, and the chain itself; N one more than your previous checkpoint of this runner and root; K
        entries the chain may grow before you sign again, default 0; valid 7 days at most; random nonce). Sign only a
        head a passing replay of a dispatched job printed. Checkpoint 23 pass 3 (P3-ER-01): the CLI checks the
        extension ITSELF, from YOUR copy of governance/archive-chain-checkpoints.json and reviewer-register.json on
        governance/phase1-controls (--checkpoints, --register) and the request's hash chain, and never reads the
        request's runner-written "extends": it refuses a head that does not extend every checkpoint of this runner and
        root since your last re-root, and a generation that is not the next one. --reroot (only when it does not
        extend) signs an explicit re-root for a key retirement or migration YOU made: a runner-side rebuild looks the
        same. Add the record to the "checkpoints" list of governance/archive-chain-checkpoints.json on
        governance/phase1-controls: the paid gate fails closed without a current one

  reviewer_cli.py owner-operation --capability EVIDENCE_REVOCATION --operation revoke --project prj_...
        --target evidence_id=evd_... --target reason=VERIFIER_DEFECT --ref REF [--hours 24] --credential-file PATH --out FILE
  reviewer_cli.py owner-operation --capability USAGE_RESOLUTION --operation accept --project prj_...
        --target usage_record=art_... --target digest=sha256:... --target reason=TEXT --ref REF --credential-file PATH --out FILE
  reviewer_cli.py owner-operation --capability CONSULTATION --operation answer --project prj_...
        --target consultation=evd_... --target digest=sha256:... --target choice=OPTION --ref REF --credential-file PATH --out FILE
        agents read the option you choose, in full, and it becomes a source of the specification: choose none that names a protected
        test or tells a value only a test holds
  reviewer_cli.py owner-operation --capability DEFECT_TICKET --operation close --project prj_...
        --target ticket=dt-... --target session=pvs-... --target reason=TEXT --ref REF --credential-file PATH --out FILE
        a defect ticket whose own tree passes now is closed, or one whose journey or check QA replaced: the list of pending items
        holds both values and says whether the replaced obligation itself passes on the new build (FAIL: the defect may still be there)
  reviewer_cli.py owner-operation --capability WAIT_ESCALATION --operation reopen --project prj_...
        --target wait=KEY --target escalation=apr_... --target reason=TEXT --ref REF --credential-file PATH --out FILE
        a wait whose escalation you DENIED counts from zero again (both values are in the run's list of pending items)
  reviewer_cli.py owner-operation --capability REQUIREMENT_REVIEW_CONTROL --operation reopen --project prj_...
        --target review=art_... --target approval=apr_... --target reason=TEXT --ref REF --credential-file PATH --out FILE
        a requirement review whose grant you revoked is asked again; you then sign a new review decision
  reviewer_cli.py owner-operation --capability INCREMENT_EXCLUSION --operation exclude --project prj_...
        --target task=tsk_... --target candidate=COMMIT --target reason=TEXT --ref REF --credential-file PATH --out FILE
        a verified build whose merge is refused for good is left out of the product (values: the DONE check's message)
  reviewer_cli.py owner-operation --capability TASK_BUDGET --operation raise --project prj_...
        --target task=tsk_... --target digest=sha256:... --target cost_usd=2.5 --target reason=TEXT --ref REF --credential-file PATH --out FILE
        a task stopped by its own budget goes on with a higher one (also tokens=, wall_seconds=; values: the run's list of pending items)
  reviewer_cli.py owner-operation --capability PROTECTED_TEST --operation accept --project prj_...
        --target test=HANDLE --target digest=sha256:... --target reason=TEXT --ref REF --credential-file PATH --out FILE
        your yes to one protected test, or to the questions open about it; the verification controller counts a person's yes in this
        form only (values and the whole command: "tests" in questions.json; read the test where the question says it lies)
        --operation retire, the same targets: the test leaves the suite for good (only for one that "tests" lists for it)
  reviewer_cli.py owner-operation --capability QA_REPLACEMENT --operation approve --project prj_...
        --target signed=sha256:... --target reason=TEXT --ref REF --credential-file PATH --out FILE
        a signed QA manifest that changes or drops an earlier check waits for a person who did not write it (value: the run's list of
        pending items; replacement-request.json on the runner shows each check as it was and as it is now). Refused when the
        registers do not say that your key and the author's belong to two people
  reviewer_cli.py owner-operation --capability RISK_ASSESSMENT --operation record --project prj_...
        --target assessment=@assessment.json --target reason=TEXT --ref REF --credential-file PATH --out FILE
        the risks of the project were assessed: {"scope": "what was looked at", "requirements": "sha256:...", "outcome":
        "NO_RISK_IDENTIFIED" or "RISKS_IDENTIFIED", "owner": {"id": "...", "kind": "human"}, "review_date": "...Z", "risks": [...]}; the
        run's list of pending items holds the requirements digest. --operation accept --target risk=KEY --target digest=sha256:...
        --target reason=TEXT accepts what is left of one risk you own
  reviewer_cli.py owner-operation --capability REQUIREMENT_CHANGE --operation propose --project prj_...
        --target requirement=req_... --target version=1 --target change=@change.json --target reason=TEXT --ref REF --credential-file PATH --out FILE
        the next version of an approved requirement; change.json holds only the fields that change ({"statement": "..."}). Another
        person with the owner role reviews and approves it, never you; --operation withdraw --target requirement=req_... --target reason=TEXT drops it before that
  reviewer_cli.py owner-operation --capability RESEARCH_ROUTE --operation expert|automated --project prj_...
        --target research_task=tsk_... --target reason=TEXT --ref REF --credential-file PATH --out FILE
        a level 2 or 3 research goes to an expert, whose review then decides it, or back to the automated route (task ids: "depths" in the
        research packet)
  reviewer_cli.py owner-operation --capability NVERSION --operation approve|withdraw --project prj_...
        --target candidates=2 --target reason=TEXT --ref REF --credential-file PATH --out FILE
        the critical parts of the project may be built in up to so many versions (2 to 5), of which the best is taken: it costs as many
        times as much. withdraw names only the reason
  reviewer_cli.py owner-operation --capability PROJECT_TRUST --operation record --project prj_...
        --target trust=@trust.json --target reason=TEXT --ref REF --credential-file PATH --out FILE
        who builds the project's releases, from where and how: {"format": "asmh-project-trust/1", "project_id": "prj_...", "version": 1
        (the next one), "trust_policy_digest", "source_repository", "release_branch", "source_baseline", "builders", "workflow"}. Your key
        signs the statement itself too, because every deployment checks it again
  reviewer_cli.py owner-operation --capability DATASET --operation declare --project prj_...
        --target dataset=@dataset.json --target reason=TEXT --ref REF --credential-file PATH --out FILE
        what one data set of the product holds: {"name": "...", "table": "..." or null, "made_by": "", "derived_from": [], "source_commit":
        "...", "fields": {"id": {"personal": false}, "email": {"personal": true, "classification": "PERSONAL" or "SENSITIVE",
        "minimisation": "why no less would do", "retention_days": 365, "deletion_test": "the obligation that shows its deletion"}}}
  reviewer_cli.py owner-operation --capability CALIBRATION_LABELS --operation answer --project prj_...
        --target family=claim_check --target examples=@examples.json --target answers=@answers-claim_check-1.json --target reason=TEXT --ref REF
        --credential-file PATH --out FILE
        your answers to a labelling sheet, signed with your own key: they are registered under your name. examples.json is the file the sheet
        was made from (its digest is signed). Another person signs their own answers; what you see differently is asked once more. With a key
        of the role LABELLER only: an owner who labels makes a second key for it
  reviewer_cli.py owner-operation --capability LABELLER_INDEPENDENCE --operation attest --project prj_...
        --target family=claim_check --target examples=@examples.json --target labeller=NAME --target "written_by=NAME, NAME" --target chosen_by=NAME
        --target reason=TEXT --ref REF --credential-file PATH --out FILE
        the owner's statement that this labeller neither wrote nor chose the examples; reason: how you know. One file for each labeller. Name
        everybody who wrote or chose them, a program too. Without it the answers of that person are not taken
  reviewer_cli.py owner-operation --capability REPLAY_DECISION --operation decide --project prj_...
        --target replay=art_... --target digest=sha256:... --target decision=ACCEPT|ACCEPT_WITH_LIMITATIONS|REJECT
        --target tolerances_approved=true|false --target scores={} --target reason=TEXT --ref REF --credential-file PATH --out FILE
        your decision as the expert on one clean replay of a paper's results. The values and the record itself are in replays/<replay>.json
        beside questions.json; scores=@scores.json gives a number from 0 to 1 for each leaf that an expert scores, {} when there is none
  reviewer_cli.py owner-operation --capability LEGAL_HOLD --operation place|release --project prj_... --status status.txt
        --target scope=project|class:SPEC|art_... --target reason=TEXT --ref REF --credential-file PATH --out FILE
  reviewer_cli.py owner-operation --capability PROJECT_KEY_CONTROL --operation revoke|reinstate|shred --project prj_...
        --status status.txt --target reason=TEXT --ref REF --credential-file PATH --out FILE
  reviewer_cli.py owner-operation --capability KEY_RECOVERY --operation attest --project prj_... --status key-recovery.json
        --target kept=TEXT --target backup_kept=TEXT --target custody_passphrase=own --target older_backups=destroyed|kept
        --ref REF --credential-file PATH --out key-recovery.signed.json
        SEC-09, choice A: you made the recovery copy of the wrapping keys and the backup away from the computer, tried both together
        (tools/restore.md), keep them where the two TEXTs say, and the custody volume opens with a passphrase of its own, which is not
        stored on the computer. older_backups=destroyed: every backup from before this one, and every copy of it, is destroyed; deletions that waited for
        that are then proved. Say kept while one may still exist: they wait on. The signed file goes beside the runner's data-protection file and counts for seven days from the
        backup, and until one of the two keys changes.
        --operation reconcile --project prj_... --target backup=sha256:... --target deleted=none --target revoked=none --target held=none
        DEC28-05: before a restoration whose present state no independent record on the computer shows, you say what you ordered until now: every
        project you had crypto-shredded, revoked or put under a legal hold, with commas between them, or none. It counts for this one backup, for 24
        hours; give the signed file with --reconciliation. The refused command prints this one with the project and the digest
        SW4-02, SEC-04: ON THE OWNER'S OWN MACHINE, OWNER_APPROVER SSH-ED25519 only. One operation on a running plane: shows
        exactly what is authorized, asks for the confirmation phrase and writes the signed file. Put it into the plane's
        directory <owner-operations>/<project>/ (a legal hold or key operation: <owner-operations>/<operations project>/, whose
        status.txt you pass with --status: it names the plane and the key status the signature is bound to). The plane applies
        it at its next maintenance round and moves it aside as applied, or as refused with the reason in refused.txt. Valid
        for at most 24 h, for this project and target only, once. A shredded project cannot be recovered by anybody.

  reviewer_cli.py replay-invalidation --report REPLAY-REPORT.json --run RUN --handle HANDLE --reason TEXT --ref REF
        [--defective-test] --credential-file PATH --out FILE
        Checkpoint 22 FEVALS-05 (owner decision 2026-12-18): the owner's signed invalidation of ONE blocking replay case
        (REGRESSION or NEW_CHECK_REFUSES_BOUND_POSITIVE) from the private replay report on the runner
        (<archive root>/replay-report.json): binds the run, test, test digest, candidate, attempt, evidence ids, the
        checks refusing it now, the reason and the reference; shows them, asks for the confirmation phrase, and signs
        with your own OWNER_APPROVER key (registered ACTIVE on governance/phase1-controls). Add the written entry to
        evals/replay/invalidated.json. --defective-test: the check is right and the test is defective
        (CORRECT_REJECTION); without it the evidence is invalidated. If the test is valid and the check is wrong, do
        not sign: fix the check.

  reviewer_cli.py data-admission-packet --project PROJECT.json --provenance SYNTHETIC_FIXTURE|PUBLIC
        --dataset-description TEXT [--dataset-source TEXT] [--dataset-licence TEXT] --out PACKET.json
        CR-0029 (owner decision 2026-12-21), ON THE RUNNER OR PLANE HOST (no key): the unsigned data-admission
        statement of one committed project (PROJECT.json: the K5 project document with its project_id, request_ref and
        repository, as the plane holds it; ControlPlane.data_admission_packet builds the same packet in process): the
        project id, the digest of its request_ref, its repository, the provenance and dataset description, runtime
        phase 1 and the pinned digest of governance/phase-profile.json. The plane re-derives every field from its own
        committed state when it admits, so a wrong packet only produces a statement the plane refuses
  reviewer_cli.py data-admission --packet PACKET.json --credential-file PATH --out SIGNED.json
        CR-0029, ON THE OWNER'S OWN MACHINE: OWNER_APPROVER SSH-ED25519 only. Show the statement, ask for the
        confirmation phrase and write the owner's signed data-admission statement (asmh-data-admission/1); the plane
        admits the project with it (ControlPlane.admit_project_data) and re-verifies it at every use. Through a runner,
        use export-request --kind data-admission / verify-request / sign-offline / import-decision instead (the
        delivered file is the same signed statement)
  reviewer_cli.py data-admission-verify --statement SIGNED.json [--packet PACKET.json] [--register PATH]
        check a signed data-admission statement against the reviewer register (default
        governance/reviewers/register.json) and, with --packet, against exactly that packet's statement

  reviewer_cli.py export-request --kind stakeholder-map|requirement-review|data-admission --packet PACKET.json
        --runner NAME [--ttl-hours H] --out REQUEST.json
        Checkpoint 24 / CP23-05, ON THE RUNNER (no key): wrap the packet the trial wrote into an exact, digest-bound
        owner decision REQUEST (kind, packet and its digest, scope, runner, fresh request id, expiry of at most 24 h).
        The runner keeps REQUEST.json (imports are checked against this copy) and prints its digest for the job log
  reviewer_cli.py verify-request --request REQUEST.json --expect-digest sha256:...
        ON THE OWNER'S OWN MACHINE: the standalone check of a transferred request (needs only the file and this CLI,
        no runner state, no register, no key): well formed, packet digest, scope, expiry, and the digest the runner
        printed. Prints what it asks for; non-zero exit when it does not verify
  reviewer_cli.py sign-offline --request REQUEST.json --expect-digest sha256:... --credential-file PATH
        --out DECISION.json [--verdict ...] [--notes TEXT] [--withdraw REQ_ID ...]
        ON THE OWNER'S OWN MACHINE: verify-request, then the usual stakeholder-map / requirement-review signing of the
        request's packet (shown, verdicts, confirmation phrase), sealed to exactly this request with the same key
        (SSH-ED25519 only: the runner verifies with the register alone). Transfer ONLY DECISION.json back
  reviewer_cli.py import-decision --request REQUEST.json --decision DECISION.json --runner NAME
        --register "$ASMH_REVIEWER_REGISTER" --ledger DIR --out FILE
        ON THE RUNNER (no key): check the signed decision against the runner's OWN request copy (exact scope, request
        and packet digests, runner, expiry), the governance register (ACTIVE key, role) and the single-use ledger DIR,
        then place the enclosed decision at FILE (the file the trial's channel ingests and verifies again). FILE is
        checked before anything is recorded; the ledger journal (RECORDED -> PUBLISHED -> CONSUMED) makes a failed or
        killed import resumable: rerun the same command with the same DECISION.json (CP24-03)

  reviewer_cli.py classifier-labels --packet PACKET.json --labels LABELS.json --credential-file PATH --out FILE
        Owner decision 9 (2026-12-23; FR-VR-08, FR-SM-04): OWNER_APPROVER only, ON THE OWNER'S OWN MACHINE. The
        failure-classifier acceptance: PACKET.json is the BLIND packet tools/classifier_accuracy.py export wrote on the
        runner (failure evidence only, never the system's answer); LABELS.json is your {case_id: recovery class},
        written from the packet alone. Shows the packet digest, the answers commitment, the thresholds and the label
        counts, asks for the confirmation phrase and writes the signed asmh-classifier-owner-labels/1 record
        (tools/classifier_accuracy.py import / compute verify it against the reviewer register)

The credential file path may also come from ASMH_REVIEWER_CREDENTIAL_FILE (a path, never a key). Since
checkpoint 24 (CP23-05) the owner's OWNER_APPROVER key is used only on the owner's own machine: never export it on a
runner or the builder machine; the runner side of every owner decision is export-request / import-decision.
"""
import argparse
import json
import os
import re
import subprocess
import sys
from typing import Mapping, Sequence
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from asmh.core.api import PolicyDenied, ValidationError, check_expiry, check_name, documents, one_person, record_digest  # noqa: E402
from asmh.core.screen import json_shown, marked, quoted, safe_screen  # noqa: E402
from asmh.evals.api import write_text_atomic  # noqa: E402
from asmh.verify.api import QaSignerRegister  # noqa: E402
from asmh.evals.reviewers import (ALGORITHMS, EVALUATION_SERVICE, HMAC, OWNER_APPROVER, ROLES, VERDICTS, ReviewerRegister,  # noqa: E402
                                  ReviewerTrust, load_credential, prepare_record, provision, sign_record,
                                  verify_record)


def _tty_confirm(summary: str) -> str:
    if not sys.stdin.isatty():
        raise PolicyDenied("signing needs an interactive terminal: the owner must type the confirmation phrase")
    sys.stderr.write(summary)
    sys.stderr.flush()
    return input("> ")


def _cred_path(args) -> Path:
    p = args.credential_file or os.environ.get("ASMH_REVIEWER_CREDENTIAL_FILE")
    if not p:
        raise ValidationError("give --credential-file PATH or set ASMH_REVIEWER_CREDENTIAL_FILE to a path")
    return Path(p)


def _write_new(path: str, body: dict) -> None:
    with open(path, "x", encoding="utf-8") as f:
        json.dump(body, f, indent=1, sort_keys=True)
        f.write("\n")


def _publish_new(partial, out) -> None:
    """Put the complete file `partial` at `out` without ever replacing a file there (checkpoint 26, equivalent-defect
    audit of CP25-02: ``link`` fails when `out` exists, where the earlier exists-check followed by ``rename`` replaced
    a file created in between); the staged name is then removed."""
    try:
        os.link(partial, out)
    except FileExistsError:
        os.unlink(partial)
        raise ValidationError(f"{out} exists: nothing written") from None
    os.unlink(partial)


def _read_json(path: str):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise
    except (OSError, ValueError) as e:
        raise ValidationError(f"{path}: unreadable or not JSON ({type(e).__name__})") from None


def _now() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _owner_sign(cred, fmt: str, body: dict, summary: str, phrase: str, confirm) -> dict:
    """Sign `body` with an OWNER_APPROVER credential after the owner types `phrase` on the terminal."""
    if cred.role != OWNER_APPROVER:
        raise PolicyDenied(f"{cred.identity} holds {cred.role}, not {OWNER_APPROVER}: this record needs the owner's key")
    typed = confirm(f"{summary}\nType exactly: {quoted(phrase)}\n")
    if (typed or "").strip() != phrase:
        raise PolicyDenied("confirmation phrase not typed: nothing signed")
    return {"format": fmt, "body": body, "signer": {"identity": cred.identity, "key_id": cred.key_id},
            "signature": cred.sign(body)}


def run_scope(text: str) -> dict:
    """One --scope: the run as named, on exactly the commit, tree and policy bundle of the checkout this tool runs from."""
    from asmh.evals.protocol import checkout_scope
    reservation, *rest = text.split(",")
    named = dict(x.partition("=")[::2] for x in rest)
    if not reservation or len(named) != len(rest) or not {"usd", "program", "model"} <= set(named) or not all(k and v for k, v in named.items()):
        raise ValidationError(f"--scope is RESERVATION,usd=USD,program=PATH,model=MODEL[,SETTING=VALUE...], not {text!r}")
    try:
        usd = float(named["usd"])
    except ValueError:
        raise ValidationError(f"--scope {text!r}: usd is a number") from None
    return checkout_scope(ROOT, reservation=reservation, budget_usd=usd, program=named.pop("program"), model=named.pop("model"),
                          settings={k: v for k, v in named.items() if k != "usd"})


def protocol_review(cred, *, decision: str, decision_ref: str, protocol_path: str | None, confirm, scope: Sequence[Mapping] = ()) -> dict:
    import yaml
    from asmh.evals.protocol import PROTOCOL_REVIEW_FORMAT, load_protocol, protocol_digest, protocol_review_body
    proto = yaml.safe_load(Path(protocol_path).read_text(encoding="utf-8")) if protocol_path else load_protocol()
    closed = [o["id"] for o in proto.get("open_items") or []] if decision == "APPROVED" else []
    body = protocol_review_body(proto, reviewer=cred.identity, decision=decision, reviewed_at=_now(),
                                decision_ref=decision_ref, closed_items=closed, scope=scope)
    d = protocol_digest(proto)
    runs = "".join(f"\n  {e['reservation']}: at most USD {e['budget_usd']:g} for the whole trial; runs {e['execution']['program']} with model "
                   f"{e['execution']['model']} and {', '.join(f'{k} {v}' for k, v in e['execution']['settings'].items()) or 'no setting'}"
                   f"\n    for project {e['project_id']}, which follows from the reservation\n"
                   f"    on candidate {e['candidate']['commit']} (tree {e['candidate']['tree']})\n"
                   f"    under policy {e['policy_digest']}" for e in marked(body.get("scope") or []))
    summary = (f"Protocol {quoted(proto.get('version'))} digest {d}\nDecision {decision} by {cred.identity}; "
               f"closes {closed or 'nothing'}; reference {quoted(decision_ref)}\n"
               f"Runs it is for: {runs or 'none'}")
    return _owner_sign(cred, PROTOCOL_REVIEW_FORMAT, body, summary, f"{decision.lower()} {d[7:19]}", confirm)


def audit_resolution(cred, *, completion: dict, decision: str, evidence: dict, outcome: str, revalidated: list[str],
                     confirm) -> dict:
    """Re-review M06: the disagreement is taken from the owner's signed audit completion itself (decision, its record
    version, trials, note), and the resolution binds the evidence digest of every affected trial as resolved by the
    evaluation service (`evidence`: trial id -> digest of its signed execution record)."""
    from asmh.evals.operator import RESOLUTION_FORMAT, audit_disagreements, resolution_body
    body_c = (completion or {}).get("body") or {}
    found = [d for d in audit_disagreements(body_c) if d.decision == decision and d.material]
    if len(found) != 1:
        raise ValidationError(f"the audit completion records no single material disagreement on {decision}")
    dis = found[0]
    missing = [t for t in dis.trials if not isinstance(evidence.get(t), str)]
    if missing:
        raise ValidationError(f"no evidence digest for affected trials {missing}")
    if not set(revalidated) <= set(dis.trials):
        raise ValidationError("re-validated trials must be affected trials of the disagreement")
    body = resolution_body(dis, outcome=outcome, revalidated_trials=revalidated, resolver=cred.identity,
                           resolved_at=_now(), affected_evidence={t: evidence[t] for t in dis.trials})
    summary = (f"Audit batch {quoted(dis.batch_id)}, operator decision {quoted(decision)} version {dis.decision_version}, trials "
               f"{list(dis.trials)}\nOutcome {outcome}; re-validated trials {revalidated or 'none'}; disagreement "
               f"{quoted(dis.digest)}")
    return _owner_sign(cred, RESOLUTION_FORMAT, body, summary, f"resolve {dis.digest[7:19]}", confirm)


def audit_completion(cred, *, sheet: dict, confirm) -> dict:
    from asmh.evals.operator import AUDIT_VERDICTS, COMPLETION_FORMAT
    body = dict(sheet)
    body.update(auditor=cred.identity, audited_at=_now())
    if body.get("format_body") != COMPLETION_FORMAT or not isinstance(body.get("sampled"), list):
        raise ValidationError("not an audit sheet (asmh-audit-completion/1)")
    missing = [e.get("decision") for e in body["sampled"] if e.get("verdict") not in AUDIT_VERDICTS]
    if missing:
        raise ValidationError(f"no verdict for sampled decisions {missing}: audit every one before signing")
    m = body.get("audit_minutes")
    if isinstance(m, bool) or not isinstance(m, (int, float)) or m < 0:
        raise ValidationError("fill in audit_minutes (your own measured audit time)")
    dis = [e for e in body["sampled"] if e["verdict"] == "DISAGREE"]
    b = marked(body)
    summary = "\n".join([
        f"Audit batch {b.get('batch_id')}: {len(body['sampled'])} sampled of {b.get('population')} operator acts",
        f"protocol {b.get('protocol_digest')}", f"register {b.get('register_digest')}",
        f"population {b.get('population_digest')}",
        f"AGREE {len(body['sampled']) - len(dis)}, DISAGREE {len(dis)} "
        f"({sum(1 for e in dis if e.get('material'))} material); {m} minutes"])
    return _owner_sign(cred, COMPLETION_FORMAT, body, summary, f"audited {str(body.get('population_digest'))[7:19]}",
                       confirm)


def _gh(path: str, *, binary: bool = False):
    """GET repos/... as GitHub reports it, through the evaluation account's own `gh` login."""
    out = subprocess.run(["gh", "api", path], capture_output=True, text=not binary, timeout=120)
    if out.returncode != 0:
        err = out.stderr if isinstance(out.stderr, str) else out.stderr.decode("utf-8", "replace")
        raise ValidationError(f"gh api could not read {path}: {err.strip()[:300]}")
    return out.stdout if binary else json.loads(out.stdout)


def _gh_run(repository: str, run_id: int) -> dict:
    return _gh(f"repos/{repository}/actions/runs/{int(run_id)}")


def report_from_archive(archive: bytes, artifact: dict) -> dict:
    """The producer's report from the artifact archive (asmh.evals.protocol.report_from_archive, CP16-02/CP17-03)."""
    from asmh.evals.protocol import report_from_archive as read
    return read(archive, artifact)


def qualification_evidence(cred, *, protocol: dict, slice_id: str, item: str, run: dict, artifact: dict,
                           archive: bytes, repository: str, observed_at: str | None = None) -> tuple[dict, dict]:
    """The signed qualification evidence record for one item and the producer report it was generated from
    (CP15-03, CP16-02). Only an EVALUATION_SERVICE credential signs it; there is no way to give the verdict."""
    from asmh.evals.protocol import QUALIFICATION_EVIDENCE_FORMAT, qualification_evidence_from_report
    if cred.role != EVALUATION_SERVICE:
        raise PolicyDenied(f"{cred.identity} holds {cred.role}, not {EVALUATION_SERVICE}: qualification evidence is "
                           "signed by the evaluation service")
    body = qualification_evidence_from_report(protocol, slice_id, item, archive=archive, run=run, artifact=artifact,
                                              repository=repository, observed_at=observed_at or _now())
    report = report_from_archive(archive, artifact)       # the same report the body was derived from
    return ({"format": QUALIFICATION_EVIDENCE_FORMAT, "body": body,
             "signer": {"identity": cred.identity, "key_id": cred.key_id}, "signature": cred.sign(body)}, report)


# V-SDD-04: said where the words are written (asmh.context.task_context words_reveal checks them)
NOTES_HELP = ("why, in your own words. After a denial an agent reads them to correct its work, so name no protected test and no "
              "value only a test holds: such sentences are withheld from the agent")


def _keys_of(register: Path) -> list[Mapping]:
    """The entries of either register, checked by its own rules."""
    body = documents.read(register, "the register")
    return (QaSignerRegister if str(body.get("format")).startswith("asmh-qa-signer-register/") else ReviewerRegister).load(register).entries


def state_person(register: Path, person: str, *, identity: str | None = None, key_id: str | None = None) -> str:
    """Write `person` into the entries of one identity or key and say which keys that person holds now, in both registers."""
    check_name(person, "--person")
    body = documents.read(register, "the register")
    _keys_of(register)                                     # a register that is damaged is not made worse
    hit = [e for e in body["entries"] if key_id is not None and e["key_id"] == key_id
           or identity is not None and one_person(e["identity"]) == one_person(identity)]
    if not hit:
        raise ValidationError(f"{register} has no entry of {identity or key_id}")
    for e in hit:
        in_order = list(e) == sorted(e)
        e["person"] = person
        for k in sorted(e) if in_order else ():            # the owner's request shows one new line, not a new file
            e[k] = e.pop(k)
    tried = register.with_name(register.name + ".new")
    write_text_atomic(tried, json.dumps(body, indent=1, ensure_ascii=False) + "\n")
    try:
        _keys_of(tried)
        os.replace(tried, register)
    finally:
        tried.unlink(missing_ok=True)
    said = [f"{person} holds, by {register.name} and the register beside it:"]
    for f in sorted({register, *(p for n in ("register.json", "qa-signers.json") if (p := register.with_name(n)).is_file())}):
        said += [f"  {f.name}: {e['identity']} ({e['role']}, {e['status']}) {e['key_id']}" for e in _keys_of(f)
                 if one_person(e.get("person", "")) == one_person(person)]
        said += [f"  {f.name}: {e['identity']} ({e['role']}) names nobody yet" for e in _keys_of(f)
                 if "person" not in e and (e["status"] == "ACTIVE" or e["role"] == "OWNER_APPROVER")]
    return "\n".join(said)


def _ask_verdict(item: str) -> str:
    if not sys.stdin.isatty():
        raise PolicyDenied("give --verdict ITEM=VERDICT for every item, or run on an interactive terminal")
    sys.stderr.write(f"Verdict for: {quoted(item)}\n  (PASS, FAIL or UNVERIFIABLE) ")
    sys.stderr.flush()
    return input("> ").strip().upper()


def _checked_packet(pf: Path) -> tuple[dict, list[str], bytes]:
    """The packet at `pf`, the paths of its source.tar and its bytes, once source.tar is checked to be the packet's archive and
    the exact git tree the packet names (asmh.evals.source_review.verify_source_archive, checkpoint 22 FEVALS-01)."""
    from asmh.evals.source_review import verify_source_archive
    packet = json.loads(Path(pf).read_text(encoding="utf-8"))
    tar = Path(pf).with_name("source.tar")
    if not tar.is_file():
        raise ValidationError(f"no source.tar next to {pf}: there is no source to review")
    raw = tar.read_bytes()
    return packet, verify_source_archive(packet, raw), raw


def checked_source(pf: Path) -> list[str]:
    """The tracked paths of the packet's source.tar, checked again just before the person signs (--packet or --wait):
    a source.tar replaced after it was unpacked or shown is refused."""
    return _checked_packet(pf)[1]


def await_packet(root: Path, *, timeout_s: float = 5400.0, poll_s: float = 5.0, sleep=None, clock=None) -> Path:
    """The first packet under `root` (any depth) without a decision; its source.tar unpacked into a new folder of the person's own at every
    call: a source/ beside the packet can be another text than the one the signature covers (FR-17-4)."""
    import io
    import tarfile
    import tempfile
    import time
    sleep, clock = sleep or time.sleep, clock or time.monotonic
    t0, told = clock(), False
    while True:
        open_ = sorted((p for p in root.glob("**/packet.json") if p.with_name("source.tar").is_file()
                        and "source" not in p.relative_to(root).parts[:-1] and not p.with_name("decision.json").exists()),
                       key=lambda p: p.stat().st_mtime)
        if open_:
            pf = open_[0]
            packet, paths, raw = _checked_packet(pf)   # FEVALS-01: the exact tree the packet names, before anything is shown
            src = Path(tempfile.mkdtemp(prefix="asmh-source-to-read-"))
            with tarfile.open(fileobj=io.BytesIO(raw)) as t:
                t.extractall(src, filter="data")
            sys.stderr.write(f"\nSource review packet {quoted(pf)}\nCommit {quoted(packet.get('commit'))}\nTree {quoted(packet.get('tree'))} "
                             f"(source.tar checked: every tracked file, {len(paths)} paths)\nSource to read: {src}\n"
                             "Tracked paths:\n" + "".join(f"  {quoted(x)}\n" for x in paths) +
                             "Checklist:\n" + "".join(f"  - {quoted(i['item'])}{' (critical)' if i.get('critical') else ''}\n"
                                                    for i in packet.get("checklist") or ()) +
                             "Read the source, then answer each item.\n")
            return pf
        if clock() - t0 > timeout_s:
            raise ValidationError(f"no source review packet appeared under {root}")
        if not told:
            sys.stderr.write(f"waiting for a source review packet under {root} ...\n")
            told = True
        sleep(poll_s)


def source_review(cred, packet: dict, *, verdicts: list[str], notes: str, confirm, ask=_ask_verdict) -> dict:
    """The person's signed source review of one packet (see asmh.evals.source_review)."""
    from asmh.evals.source_review import decision_body, sign_decision
    given = {}
    for v in verdicts:
        item, sep, verdict = v.rpartition("=")
        if not sep or not item:
            raise ValidationError(f"--verdict {v!r}: expected ITEM=VERDICT")
        given[item] = verdict.strip().upper()
    if packet.get("questions"):
        sys.stderr.write("The product validation could not decide these. They need no verdict; if one is not intended, deny the item it breaks or say so "
                         "in --notes:\n" + "".join(f"  ? {quoted(q)}\n" for q in packet["questions"]))
    items = {i["item"]: given[i["item"]] if i["item"] in given else ask(i["item"])
             for i in packet.get("checklist") or ()}
    extra = sorted(set(given) - set(items))
    if extra:
        raise ValidationError(f"verdicts for items not in the checklist: {extra}")
    body = decision_body(packet, items, identity=cred.identity, role=cred.role, key_id=cred.key_id, notes=notes)
    return sign_decision(body, cred, confirm)


def _ask_methods(table: dict, ask=None) -> tuple[str, list[str], str]:
    """How each criterion is verified: one answer for the whole table. Anything but the full yes is a DENY that names the criteria."""
    from asmh.verify.api import observation
    if ask is None:
        if not sys.stdin.isatty():
            raise PolicyDenied("give --verdict, and --acknowledge for every criterion, or run on an interactive terminal")
        ask = input
    rows = observation.shown(marked(table))                   # marked value by value: no text can look like another row
    sys.stderr.write("\nHOW EACH CRITERION IS CHECKED\n\n" + "\n\n".join(f"{n}. {r['text']}" for n, r in enumerate(rows, 1)) + "\n\n")
    while True:
        sys.stderr.write(f"Can each of these {len(rows)} checks show what its criterion means, without anything the check cannot do?\n"
                         f"Type ALL {len(rows)} for yes to every one. Otherwise the numbers that it cannot show OR that you are not sure of, and why on the "
                         "same line (for example: 3 5 the rate comes from a bank) ")
        sys.stderr.flush()
        said = ask("> ").split()
        if [w.upper() for w in said] == ["ALL", str(len(rows))]:
            return "APPROVE", [r["criterion"] for r in rows], ""
        numbers = []
        while said and re.fullmatch(r"[0-9]{1,5},?", said[0]):
            numbers.append(int(said.pop(0).rstrip(",")))
        if numbers and all(1 <= n <= len(rows) for n in numbers):
            which = ", ".join(rows[n - 1]["criterion"] for n in dict.fromkeys(numbers))
            return "DENY", [], f"the check named for these criteria cannot show them, or I am not sure: {which}. {' '.join(said)}".strip()
        sys.stderr.write(f"Not understood: nothing is signed yet. The numbers go from 1 to {len(rows)}.\n")


def approval_review(cred, packet: dict, *, verdict: str | None, acknowledged: list[str], notes: str, confirm,
                    statement: dict | None = None) -> dict:
    """The person's signed decision of one open approval (see asmh.evals.approval_review)."""
    from asmh.evals.approval_review import decision_body, methods_of, sign_decision, verdicts_of
    sys.stderr.write(json_shown(packet) + "\n")
    sys.stderr.write("Your signature covers every field shown above, and the verdict, words and acknowledgements you give below.\n")
    methods = methods_of(packet)
    if methods is not None and verdict is None:
        verdict, acknowledged, notes = _ask_methods(methods)
    if verdict is None:
        if not sys.stdin.isatty():
            raise PolicyDenied("give --verdict, or run on an interactive terminal")
        sys.stderr.write(f"Your verdict on this approval ({' or '.join(verdicts_of(packet))}) ")
        sys.stderr.flush()
        verdict = input("> ").strip().upper()
        if verdict == "DENY" and not notes:
            sys.stderr.write("What is wrong? The agent that corrects it reads your words (one line; Enter alone gives none) ")
            sys.stderr.flush()
            notes = input("> ").strip()
    body = decision_body(packet, verdict, identity=cred.identity, role=cred.role, key_id=cred.key_id, notes=notes,
                         acknowledged=acknowledged, statement=statement)
    return sign_decision(body, cred, confirm)


def _ask_test_verdict(test: dict) -> str:
    if not sys.stdin.isatty():
        raise PolicyDenied("give --verdict HANDLE=VERDICT for every test, or run on an interactive terminal")
    test = marked(test)
    c = test.get("criterion") or {}
    sys.stderr.write(f"\nTest {test['handle']} (obligation {test.get('obligation_id')}, {test.get('mode')})\n"
                     f"Criterion {c.get('id')}\n  Given {c.get('given')}\n  When  {c.get('when')}\n  Then  {c.get('then')}\n"
                     f"Controller analysis: {json.dumps(test.get('analysis'), sort_keys=True)}\n"
                     f"Null-candidate run: {json.dumps(test.get('vacuity'), sort_keys=True)}\n"
                     f"Evidence it supports: {', '.join(test.get('evidence_ids') or ())}\n"
                     f"--- body ---\n{test.get('body')}\n--- end ---\n"
                     "Does this test check the criterion, with its exact values, and fail a wrong product?\n"
                     "  (APPROVE or DENY) ")
    sys.stderr.flush()
    return input("> ").strip().upper()


def test_review(cred, packet: dict, *, verdicts: list[str], notes: str, confirm, ask=_ask_test_verdict) -> dict:
    """The person's signed review of a qualification test-review packet (see asmh.evals.test_review_packet)."""
    from asmh.evals.test_review_packet import check_bodies, decision_body, sign_decision
    check_bodies(packet)                                      # before the first one is shown
    given = {}
    for v in verdicts:
        item, sep, verdict = v.rpartition("=")
        if not sep or not item:
            raise ValidationError(f"--verdict {v!r}: expected HANDLE=VERDICT")
        given[item] = verdict.strip().upper()
    items = {t["handle"]: given[t["handle"]] if t["handle"] in given else ask(t) for t in packet.get("tests") or ()}
    extra = sorted(set(given) - set(items))
    if extra:
        raise ValidationError(f"verdicts for tests not in the packet: {extra}")
    body = decision_body(packet, items, identity=cred.identity, role=cred.role, key_id=cred.key_id, notes=notes)
    return sign_decision(body, cred, confirm)


def _requirement_lines(req: dict) -> list[str]:
    """Every bound field of one requirement of the packet, for a person (CP33-IR03). A field without a line of its own is
    printed as it is, so nothing the decision signs stays unseen."""
    req = marked(req)
    def text(v):
        return v if isinstance(v, str) else json.dumps(v, sort_keys=True, ensure_ascii=False)
    out = [f"Requirement {req['id']} v{req.get('version')}: {req.get('title')}", f"  {req.get('statement')}",
           f"  Kind: {req.get('kind')}, priority {req.get('priority')}{', critical' if req.get('critical') else ''}, "
           f"data class {req.get('data_class')}"]
    for c in req.get("acceptance_criteria") or ():
        out.append(f"  Criterion {c.get('id')}: given {c.get('given')}; when {c.get('when')}; then {c.get('then')}")
        out += [f"    {k}: {text(v)}" for k, v in sorted(c.items()) if k not in ("id", "given", "when", "then")]
    out += [f"  Must not: {p.get('rule')}" for p in req.get("prohibitions") or ()]
    if req.get("quality_characteristic") or req.get("target"):
        out.append(f"  Quality: {req.get('quality_characteristic')}, target {req.get('target')}")
    out += [f"  Clarified: {c.get('text')} (answer {text(c.get('answer'))}; criterion {c.get('criterion') or 'none'})"
            for c in req.get("clarifications") or ()]
    out += [f"  Assumes {a.get('id')}: {a.get('statement')} ({a.get('validation_status', 'UNVALIDATED')})"
            for a in req.get("assumptions") or ()]
    out += [f"  Source: {text(s)}" for s in req.get("source_refs") or ()]
    shown = {"id", "version", "title", "statement", "kind", "priority", "critical", "data_class", "acceptance_criteria", "criteria",
             "prohibitions", "quality_characteristic", "target", "clarifications", "assumptions", "assumption_ids",
             "source_refs", "spec_binding", "authors"}
    return out + [f"  {k.replace('_', ' ').capitalize()}: {text(v)}" for k, v in sorted(req.items()) if k not in shown]


def _ask_requirement_item(item: str, packet: dict) -> dict:
    if not sys.stdin.isatty():
        raise PolicyDenied("give --verdict ITEM=VERDICT:EVIDENCE for every item, or run on an interactive terminal")
    rid = item.split(":", 1)[0]
    req = next((r for r in packet.get("requirements") or () if r["id"] == rid), None)
    if req is not None:
        sys.stderr.write("\n" + "\n".join(_requirement_lines(req)) + "\n")
    sys.stderr.write(f"Item {quoted(item)}\n  (PASS, FAIL or UNVERIFIABLE) ")
    sys.stderr.flush()
    verdict = input("> ").strip().upper()
    sys.stderr.write("  Evidence (what you checked): ")
    sys.stderr.flush()
    return {"verdict": verdict, "evidence": input("> ").strip()}


def _ask_security(p: dict) -> dict | None:
    """CR-0084 clause 4: the person's own answer where the rule found nothing. No terminal, an empty answer or no reason: no answer (yes)."""
    if not sys.stdin.isatty():
        return None
    sys.stderr.write(f"  {p['requirement']}: {p['why']}\n  Is it security-relevant? (yes or no; empty counts as yes) ")
    sys.stderr.flush()
    said = input("> ").strip().lower()
    if said not in ("yes", "no"):
        return None
    sys.stderr.write("  Your reason: ")
    sys.stderr.flush()
    why = input("> ").strip()
    return {"relevant": said == "yes", "why": why} if why else None


def requirement_review(cred, packet: dict, *, verdicts: list[str], notes: str, confirm,
                       ask=_ask_requirement_item, withdraw=(), security=(), ask_security=_ask_security) -> dict:
    """The person's signed REQUIREMENT_REVIEW of one packet (see asmh.req.signed_review). `withdraw`: requirements the owner
    takes out for good (RUN-09); each needs a FAIL verdict on one of its own items, the SET items are judged without it. `security`
    (CR-0084): REQ_ID=yes|no:REASON, the person's answers; a "no" exists only when the person gives it with a reason."""
    from asmh.req.api import review_decision_body, sign_review_decision
    given = {}
    for v in verdicts:
        item, sep, rest = v.rpartition("=")
        verdict, sep2, evidence = rest.partition(":")
        if not sep or not item or not sep2:
            raise ValidationError(f"--verdict {v!r}: expected ITEM=VERDICT:EVIDENCE")
        given[item] = {"verdict": verdict.strip().upper(), "evidence": evidence.strip()}
    extra = sorted(set(given) - set(packet.get("items") or ()))
    if extra:
        raise ValidationError(f"verdicts for items not in the review: {extra}")
    answers = {}
    for v in security:
        rid, sep, rest = v.partition("=")
        said, sep2, why = rest.partition(":")
        if not sep or not rid.strip() or not sep2 or said.strip().lower() not in ("yes", "no") or not why.strip():
            raise ValidationError(f"--security {v!r}: expected REQ_ID=yes|no:REASON")
        answers[rid.strip()] = {"relevant": said.strip().lower() == "yes", "why": why.strip()}
    if packet.get("security"):
        sys.stderr.write("\nIs each requirement security-relevant, or does it affect what crosses a trust boundary (what the server takes from outside)? Yes gives its tasks the hardest tests. You sign these answers:\n")
        for p in marked(packet["security"]):
            rid, mine = p["requirement"], p["requirement"] in answers
            if not mine and not p["relevant"] and (said := ask_security(p)):
                answers[rid], mine = said, True
            x = {**p, **answers.get(rid, {})}
            sys.stderr.write(f"  {'YES' if x['relevant'] or not mine else 'NO '} {rid}: "
                             + (f"{x['why']}{' (your answer)' if mine else ''}\n" if mine or x["relevant"] else "you gave no answer, which counts as yes\n"))
        sys.stderr.write("A no needs your own reason. Give or correct an answer with --security REQ_ID=yes:REASON or --security REQ_ID=no:REASON.\n")
    for q in marked(packet.get("questions") or ()):         # what the request coverage check could not decide
        sys.stderr.write(f"\nPlease check part {q['part']} of the request, \"{q['text']}\": {q['question']}\n")
    for p in marked(packet.get("withdrawal_proposals") or ()):      # decision 14: shown before any verdict is asked for
        sys.stderr.write(f"\nAn agent proposes to withdraw {p['requirement']} version {p['version']} for good: {p['reason']}\n  "
                         + ("(you refused this before for the same content)\n" if p.get("status") != "OPEN" else
                            "accepted with --withdraw and a FAIL verdict on one of its items" if p["requirement"] not in withdraw else "you accept it")
                         + ("" if p["requirement"] in withdraw or p.get("status") != "OPEN" else "; signing without that refuses it\n"))
    items = {i: given[i] if i in given else ask(i, packet) for i in packet.get("items") or ()}
    body = review_decision_body(packet, items, identity=cred.identity, role=cred.role, key_id=cred.key_id,
                                notes=notes, withdraw=withdraw, security=answers)
    return sign_review_decision(body, cred, confirm)


def data_admission(cred, packet: dict, *, confirm) -> dict:
    """CR-0029: the owner's signed data-admission statement of one project (asmh.core.data_admission): OWNER_APPROVER
    SSH-ED25519 only, after the confirmation phrase; the packet's digest is checked first."""
    from asmh.core.api import sign_data_statement
    return sign_data_statement(packet, cred, confirm)


def data_admission_packet_of(project: dict, *, provenance: str, dataset: dict) -> dict:
    """CR-0029: the unsigned statement packet of a K5 project document (project_id, request_ref, repository)."""
    from asmh.core.api import RUNTIME_PHASE, data_admission_packet, data_statement_of
    if not isinstance(project, dict) or not isinstance(project.get("project_id"), str):
        raise ValidationError("--project: a K5 project document with its project_id")
    return data_admission_packet(data_statement_of(project_id=project["project_id"],
                                                   request_ref=project.get("request_ref"),
                                                   repository=project.get("repository"), provenance=provenance,
                                                   dataset=dataset, phase=RUNTIME_PHASE))


def stakeholder_map(cred, packet: dict, *, confirm) -> dict:
    """The owner's signed confirmation of a project's stakeholder map (see asmh.req.signed_review)."""
    from asmh.req.api import sign_stakeholder_map, stakeholder_map_body
    body = stakeholder_map_body(packet, identity=cred.identity, role=cred.role, key_id=cred.key_id)
    return sign_stakeholder_map(body, cred, confirm)


def research_decision(cred, packet: dict, *, decision: str, content: dict, confirm) -> dict:
    """The owner's signed research decision (asmh.sched.research_decisions), bound to the state the packet shows."""
    from asmh.sched.research_decisions import CATALOG, CLAIM_CHECK, FORMAT, catalog_content, decision_body
    if packet.get("format") != "asmh-research-packet/1":
        raise ValidationError("--packet: not a research packet")
    if decision == CATALOG:
        content, replaces = catalog_content(content), packet["catalog"]["replaces"]
        shown = json.dumps(content, indent=1, sort_keys=True)
    elif decision == CLAIM_CHECK:
        rows = [d for d in packet["claim_checks"] if d["job_id"] == content["job_id"]]
        if len(rows) != 1:
            raise ValidationError(f"the packet shows no claim check of job {content['job_id']!r} that waits for a person")
        replaces, content = rows[0]["replaces"], {**content, "check_id": rows[0]["check_id"]}
        shown = (json.dumps({k: v for k, v in rows[0].items() if k != "replaces"}, indent=1, sort_keys=True)
                 + f"\nyour decision: {quoted(content['verdict'])} ({quoted(content['rationale'])})")
    else:
        rows = [d for d in packet["depths"] if d["task_id"] == content["task_id"]]
        if len(rows) != 1:
            raise ValidationError(f"the packet shows no open research task {content['task_id']!r}")
        replaces = rows[0]["replaces"]
        shown = (f"task {quoted(content['task_id'])}: {quoted(rows[0]['objective'])}\nresearch depth {quoted(rows[0]['level'])} "
                 f"({quoted(rows[0]['rule'])}) -> {quoted(content['level'])}")
    body = decision_body(packet["project_id"], decision, replaces, content, identity=cred.identity, at=_now())
    d = record_digest(body)
    return _owner_sign(cred, FORMAT, body, f"Project {quoted(packet['project_id'])}, research decision {decision}, replaces version "
                       f"{replaces['version']}\n{shown}", f"decide {d[7:19]}", confirm)


def slice_review(cred, directory: Path, *, verdict: str, notes: str, minutes: float, confirm) -> dict:
    """The owner's signed review of a research-to-code slice archive (asmh.evals.slice_archive), bound to its manifest."""
    from asmh.evals.slice_archive import REVIEW_FORMAT, review_body, slice_problems
    body = review_body(directory, verdict=verdict, notes=notes, minutes=minutes, identity=cred.identity, at=_now())
    d = body["manifest_digest"]
    known = "\n".join(f"  - {quoted(x)}" for x in slice_problems(directory))
    before = json.loads((Path(directory) / "slice.json").read_text(encoding="utf-8")).get("earlier_baselines") or []
    known += "".join(f"\n  - a baseline before the archived one: {quoted(json.dumps(b, sort_keys=True))}" for b in before)
    return _owner_sign(cred, REVIEW_FORMAT, body, f"Slice run {quoted(body['run'])}, manifest {d}\nWhat the archive does not show:\n{known}\n"
                       f"Your verdict: {verdict}", f"{verdict.lower()} {d[7:19]}", confirm)


def reconcile(cred, state: Path, *, reason: str, lost_process_charged_usd: float | None, confirm) -> dict:
    """The owner's signed reconciliation of the trial kept in `state` (see asmh.evals.trial_resume, N2-08). The change
    is the one the refused resume recorded, accepted only when it answers the CURRENT identity record. Cold review 3
    N3-04: the owner's OWNER_APPROVER key only (TR.RECONCILIATION_SIGNER_ROLES), refused before anything is read."""
    from asmh.evals import trial_resume as TR
    if cred.role not in TR.RECONCILIATION_SIGNER_ROLES:
        raise PolicyDenied(f"{cred.identity} holds {cred.role}: a trial reconciliation is signed with the owner's "
                           f"{'/'.join(TR.RECONCILIATION_SIGNER_ROLES)} key only")
    rec = TR.read_record(state)                       # authenticated with the runner's trial-state key
    req_path = Path(state) / TR.RECONCILIATION_REQUEST
    accept: dict = {}
    if req_path.is_file():
        req = json.loads(req_path.read_text(encoding="utf-8"))
        want = TR.reconciliation_binding(rec)
        if not isinstance(req, dict) or req.get("format") != TR.RECONCILIATION_REQUEST_FORMAT \
                or any(req.get(k) != v for k, v in want.items()) or not isinstance(req.get("changes"), dict):
            raise ValidationError(f"{req_path.name} does not answer the trial's current identity record (stale): "
                                  "dispatch the resume again; its refusal writes the current change")
        accept = req["changes"]
    if not accept and lost_process_charged_usd is None:
        raise ValidationError("nothing to reconcile: no recorded environment change and no lost-process spend given")
    body = TR.reconciliation_body(rec, accept=accept, reason=reason, identity=cred.identity, role=cred.role,
                                  key_id=cred.key_id, lost_process_charged_usd=lost_process_charged_usd)
    return TR.sign_reconciliation(body, cred, confirm)


def replay_invalidation(cred, report: dict, *, run: str, handle: str, reason: str, ref: str, defective_test: bool,
                        confirm) -> dict:
    """FEVALS-05: the owner's signed invalidation of one blocking replay case of the private replay report, bound to
    the case and the checks refusing it now (asmh.evals.replay_gate). OWNER_APPROVER only."""
    from asmh.evals import replay_gate as RG
    from asmh.evals.run_archive import BLOCKING
    if cred.role not in RG.INVALIDATION_SIGNER_ROLES:
        raise PolicyDenied(f"{cred.identity} holds {cred.role}: a replay invalidation is signed with the owner's "
                           f"{'/'.join(RG.INVALIDATION_SIGNER_ROLES)} key only")
    cases = [c for r in report.get("runs") or () for c in r.get("tests") or ()
             if str(c.get("run")) == str(run) and c.get("handle") == handle]
    if len(cases) != 1:
        raise ValidationError(f"the replay report holds {len(cases)} case(s) of run {run} test {handle}, not one")
    case = cases[0]
    if case.get("classification") not in BLOCKING:
        raise ValidationError(f"case {handle} of run {run} is {case.get('classification')}, not blocking: nothing to "
                              "invalidate")
    try:
        body = RG.invalidation_body(case, checks=case.get("refused_by") or (), reason=reason, ref=ref,
                                    defective_test=defective_test, identity=cred.identity, role=cred.role,
                                    key_id=cred.key_id)
        return RG.sign_invalidation(body, cred, confirm)
    except ValueError as e:
        raise ValidationError(str(e)) from None


def _classifier_accuracy():
    """tools/classifier_accuracy.py (beside this file), however this CLI was imported."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("classifier_accuracy", Path(__file__).resolve().with_name(
        "classifier_accuracy.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def classifier_labels(cred, packet: dict, labels: dict, *, confirm) -> dict:
    """Owner decision 9: the owner's signed blind labels of the failure-classifier acceptance packet (OWNER_APPROVER
    only; the body binds the packet digest, the answers commitment, the thresholds and every label)."""
    CA = _classifier_accuracy()
    if cred.role != OWNER_APPROVER:
        raise PolicyDenied(f"{cred.identity} holds {cred.role}, not {OWNER_APPROVER}: the classifier labels are the "
                           "owner's")
    body = CA.labels_body(packet, labels, identity=cred.identity, key_id=cred.key_id, labelled_at=_now())
    return _owner_sign(cred, CA.LABELS_FORMAT, body, CA.labels_summary(marked(body)), CA.labels_phrase(body), confirm)


def _plane_status(args) -> tuple[str, dict]:
    """The plane and the project's entry of the status file the plane wrote for the owner."""
    if not args.status:
        raise ValidationError(f"{args.capability} needs --status: the status.txt of the plane's operations project")
    try:
        doc = json.loads(Path(args.status).read_text(encoding="utf-8"))
        return str(doc["plane"]), dict(doc["projects"][args.project])
    except KeyError:
        raise ValidationError(f"the status file names no project {args.project}") from None
    except (OSError, ValueError, TypeError):
        raise ValidationError("the status file is not the one the plane wrote (or it states why it has none)") from None


def owner_operation_predicate(args, now) -> dict:
    """The exact operation the owner authorizes: capability, operation, project, target and, for the plane's operations, what
    its status file says they are bound to."""
    import uuid
    from datetime import timedelta

    from asmh.policy.api import (ATTESTATIONS, CALIBRATION_LABELS, DATASET, KEY_RECOVERY, LABELLER_INDEPENDENCE, LEGAL_HOLD, OWNER_OPERATIONS, PLANE_OPERATIONS, PROJECT_KEY_CONTROL,
                                 REPLAY_DECISION, REQUIREMENT_CHANGE, RISK_ASSESSMENT)
    known = {**OWNER_OPERATIONS, **ATTESTATIONS}
    if args.operation not in known.get(args.capability, ()):
        raise ValidationError(f"no operation {args.capability} {args.operation}; one of { {k: list(v) for k, v in known.items()} }")
    if not 0 < args.hours <= 24:
        raise ValidationError("--hours is above 0 and at most 24")
    target = dict(t.split("=", 1) for t in args.target if "=" in t)
    for capability, name in ((REQUIREMENT_CHANGE, "change"), (RISK_ASSESSMENT, "assessment"), (DATASET, "dataset"), (CALIBRATION_LABELS, "answers"),
                             (REPLAY_DECISION, "scores")):   # the file's content is what is signed
        if args.capability == capability and target.get(name, "").startswith("@"):
            target[name] = json.dumps(json.loads(Path(target[name][1:]).read_text(encoding="utf-8")), ensure_ascii=False, sort_keys=True)
    if args.capability in (CALIBRATION_LABELS, LABELLER_INDEPENDENCE) and target.get("examples", "").startswith("@"):
        target["examples"] = record_digest(json.loads(Path(target["examples"][1:]).read_text(encoding="utf-8")))
    if len(target) != len(args.target) or not target:
        raise ValidationError("--target is name=value, each name once")
    bound = {}
    if args.capability == KEY_RECOVERY and args.operation == "reconcile":
        from asmh.evals.current_deletions import statement_target
        target = statement_target(target)
    elif args.capability == KEY_RECOVERY:
        from asmh.evals.key_recovery import attestation_target
        if not args.status:
            raise ValidationError(f"{KEY_RECOVERY} names --status key-recovery.json")
        project, target = attestation_target(args.status, target)
        if project != args.project:
            raise ValidationError(f"the demonstration is of the operations project {project}, not {args.project}")
    if args.capability in PLANE_OPERATIONS:
        plane, entry = _plane_status(args)
        want = {"reason", "scope"} if args.capability == LEGAL_HOLD else {"reason"}
        if set(target) != want or not all(v.strip() for v in target.values()):
            raise ValidationError(f"{args.capability} names the targets {sorted(want)}")
        if args.capability == PROJECT_KEY_CONTROL:
            bound = {"plane": plane, "prior": entry["prior"]}
        else:
            target["plane"] = plane

    def iso(d) -> str:
        return d.strftime("%Y-%m-%dT%H:%M:%SZ")
    return {"capability": args.capability, "operation": args.operation, "projects": [args.project], "target": target, **bound,
            "decision_ref": args.ref, "nonce": uuid.uuid4().hex,
            "granted_at": iso(now), "expires_at": iso(now + timedelta(hours=args.hours))}


def owner_operation(cred, args, *, confirm) -> dict:
    """The owner's signed operation for a running plane (asmh.sched.owner_operations). OWNER_APPROVER SSH-ED25519 only."""
    from datetime import datetime, timezone

    from asmh.policy.api import PROJECT_TRUST, sign_owner_operation
    predicate = owner_operation_predicate(args, datetime.now(timezone.utc))
    if args.capability == PROJECT_TRUST:
        predicate["target"] = _signed_trust(cred, args.project, predicate["target"])
    return sign_owner_operation(predicate, cred, confirm)


def _signed_trust(cred, project: str, target: dict) -> dict:
    """The target of PROJECT_TRUST: the statement of the file with the owner's signature over it. It leaves this process only inside the
    operation, which the owner confirms after reading it."""
    from asmh.release.api import signed_body, trust_problem
    if set(target) != {"trust", "reason"} or not target["trust"].startswith("@"):
        raise ValidationError("PROJECT_TRUST names the targets trust=@FILE and reason")
    try:
        record = json.loads(Path(target["trust"][1:]).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise ValidationError(f"the trust statement cannot be read: {e}") from None
    why = trust_problem(record) or (f"it is about {record['project_id']}, not {project}" if record["project_id"] != project else None)
    if why:
        raise ValidationError(f"the trust statement: {why}")
    signed = {"record": record, "signed_by": {"identity": cred.identity, "key_id": cred.key_id}, "signature": cred.sign(signed_body(record))}
    return {"signed": json.dumps(signed, ensure_ascii=False, sort_keys=True), "reason": target["reason"]}


def archive_op(cred, request: dict, *, reason: str, ref: str, confirm) -> dict:
    """CP22-04: the owner's signed authorization of one archive-authority operation (first bootstrap, adoption,
    baseline, archive or key retirement, root migration) exactly as the runner's dry run printed its REQUEST
    (asmh.evals.replay_gate). OWNER_APPROVER only."""
    from asmh.evals import replay_gate as RG
    if cred.role not in RG.ARCHIVE_OP_SIGNER_ROLES:
        raise PolicyDenied(f"{cred.identity} holds {cred.role}: an archive-authority operation is signed with the "
                           f"owner's {'/'.join(RG.ARCHIVE_OP_SIGNER_ROLES)} key only")
    try:
        body = RG.archive_op_body(request, reason=reason, ref=ref, identity=cred.identity, role=cred.role,
                                  key_id=cred.key_id)
        return RG.sign_archive_op(body, cred, confirm)
    except ValueError as e:
        raise ValidationError(str(e)) from None


def archive_checkpoint(cred, request: dict, *, generation: int, max_tail: int, reason: str, ref: str,
                       confirm, checkpoints: list | None = None, trust=None, reroot: bool = False) -> dict:
    """cp23 fix wave 2 (F-EVALS-01): the owner's signed checkpoint of the runner's archive chain head, exactly as
    ``replay_checks.py --checkpoint-request`` printed it (asmh.evals.replay_gate). OWNER_APPROVER only.
    cp23 pass 3 (P3-ER-01): ``checkpoints`` (the owner's governance checkpoint list) and ``trust`` (the governance
    register) are required: the CLI computes the extension itself (replay_gate.checkpoint_extension over the request's
    hash chain) and NEVER reads the request's runner-written ``extends``; it refuses a head that does not extend every
    verified checkpoint of this runner and root since the last re-root (unless ``reroot``, the owner's explicit
    re-root, which it refuses when the head does extend or there is nothing to re-root), and any generation but the
    next one."""
    from asmh.evals import replay_gate as RG
    if cred.role not in RG.CHECKPOINT_SIGNER_ROLES:
        raise PolicyDenied(f"{cred.identity} holds {cred.role}: an archive chain checkpoint is signed with the owner's "
                           f"{'/'.join(RG.CHECKPOINT_SIGNER_ROLES)} key only")
    ext = RG.checkpoint_extension(request, checkpoints, trust=trust)
    refuse = list(ext["chain_problems"])
    if not refuse and ext["next_generation"] is None:
        refuse = list(ext["problems"])
    if not refuse and generation != ext["next_generation"]:
        refuse.append(f"generation {generation} is not the next one of this runner and root in your governance list "
                      f"({ext['next_generation']})")
    if not refuse and reroot:
        if ext["first"]:
            refuse.append("--reroot: there is no earlier checkpoint of this runner and root to re-root")
        elif ext["ok"]:
            refuse.append("--reroot: the head extends your earlier checkpoints; no re-root is needed (sign without it)")
        elif any("CHECKPOINT_REFUSED" in p for p in ext["problems"]):
            refuse += ext["problems"]
    elif not refuse and not ext["ok"]:
        refuse += ext["problems"] + ["sign only a head that extends your earlier checkpoints, or (only for a key "
                                     "retirement or migration you made yourself) an explicit --reroot"]
    if refuse:
        raise ValidationError("archive chain checkpoint refused, nothing signed: " + "; ".join(refuse))
    try:
        body = RG.checkpoint_body(request, generation=generation, max_tail=max_tail, reason=reason, ref=ref,
                                  identity=cred.identity, role=cred.role, key_id=cred.key_id, reroot=bool(reroot))
        return RG.sign_checkpoint(body, cred, confirm, extends=ext)
    except ValueError as e:
        raise ValidationError(str(e)) from None


def _governance_checkpoint_list(path: str) -> list:
    """The owner's own copy of governance/archive-chain-checkpoints.json (a missing or malformed file is refused)."""
    from asmh.evals import replay_gate as RG
    try:
        m = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise ValidationError(f"--checkpoints {path}: unreadable ({type(e).__name__})") from None
    if not isinstance(m, dict) or m.get("format") != RG.CHECKPOINTS_FORMAT or not isinstance(m.get("checkpoints"), list):
        raise ValidationError(f"--checkpoints {path}: not a {RG.CHECKPOINTS_FORMAT} document")
    return list(m["checkpoints"])


def main(argv=None, confirm=_tty_confirm) -> int:
    with safe_screen():
        return _main(argv, confirm)


def _main(argv, confirm) -> int:
    ap = argparse.ArgumentParser(prog="reviewer_cli.py", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("provision")
    p.add_argument("--role", required=True, choices=ROLES)
    p.add_argument("--identity", required=True)
    p.add_argument("--expires-at", help="the key counts until this time (YYYY-MM-DDTHH:MM:SSZ); without it, until it is revoked")
    p.add_argument("--credential-file", required=True)
    p.add_argument("--algorithm", default=HMAC, choices=ALGORITHMS)
    p.add_argument("--person", help="the human who holds the key, as in every other entry of theirs")
    p = sub.add_parser("prepare")
    for a in ("--registry", "--task", "--review-author", "--review-ref", "--signer", "--key-id", "--out"):
        p.add_argument(a, required=True)
    p.add_argument("--verdict", required=True, choices=VERDICTS)
    p.add_argument("--notes", default="", help=NOTES_HELP)
    p = sub.add_parser("sign")
    p.add_argument("--credential-file")
    p.add_argument("--record", required=True)
    p.add_argument("--out", required=True)
    p = sub.add_parser("verify")
    p.add_argument("--registry", required=True)
    p.add_argument("--register", required=True)
    p.add_argument("--credential-file")
    p.add_argument("--record", required=True)
    p = sub.add_parser("revoke")
    p.add_argument("--register", required=True)
    p.add_argument("--key-id", required=True)
    p.add_argument("--reason", required=True)
    p = sub.add_parser("person")
    p.add_argument("--register", required=True)
    p.add_argument("--person", required=True)
    of = p.add_mutually_exclusive_group(required=True)
    of.add_argument("--identity")
    of.add_argument("--key-id")
    p = sub.add_parser("protocol-review")
    p.add_argument("--credential-file")
    p.add_argument("--decision", required=True, choices=("APPROVED", "CHANGES_REQUESTED"))          # asmh.evals.protocol.REVIEW_DECISIONS
    p.add_argument("--decision-ref", required=True)
    p.add_argument("--protocol")
    p.add_argument("--scope", action="append", default=[], metavar="RESERVATION,usd=USD,program=PATH,model=MODEL[,SETTING=VALUE...]",
                   help="a run the approval is for, on the candidate this checkout holds (repeatable; model=none: no provider; settings: what the program is told, "
                        "such as request=full; its refusal shows the whole line)")
    p.add_argument("--out", required=True)
    p = sub.add_parser("audit-resolution")
    p.add_argument("--credential-file")
    for a in ("--completion", "--decision", "--evidence", "--out"):
        p.add_argument(a, required=True)
    p.add_argument("--outcome", required=True, choices=("OPERATOR_UPHELD", "OPERATOR_OVERRULED"))
    p.add_argument("--revalidated", default="")
    p = sub.add_parser("audit-completion")
    p.add_argument("--credential-file")
    p.add_argument("--sheet", required=True)
    p.add_argument("--out", required=True)
    p = sub.add_parser("qualification-evidence")
    p.add_argument("--credential-file")
    for a in ("--protocol", "--slice", "--item", "--out", "--report-out"):
        p.add_argument(a, required=True)
    p.add_argument("--run-id", type=int)
    p.add_argument("--artifact-id", type=int)
    p.add_argument("--run-json")
    p.add_argument("--artifact-json")
    p.add_argument("--artifact-zip")
    p.add_argument("--repository", default="pmgarg/asmh")
    p = sub.add_parser("source-review-verify")
    p.add_argument("--packet", required=True)
    p.add_argument("--decision", required=True)
    p.add_argument("--register", default=str(ROOT / "governance/reviewers/register.json"))
    p = sub.add_parser("source-review")
    p.add_argument("--credential-file")
    p.add_argument("--packet")
    p.add_argument("--out")
    p.add_argument("--wait", nargs="?", const=str(Path.home() / "asmh-source-reviews"))
    p.add_argument("--verdict", action="append", default=[])
    p.add_argument("--notes", default="", help=NOTES_HELP)
    p = sub.add_parser("approval-review")
    p.add_argument("--credential-file")
    p.add_argument("--packet", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--verdict", choices=("APPROVE", "DENY", "ACCEPT", "REJECT", "SPEC_GAP", "NOT_A_DEFECT", "STATE", "REOPEN"))
    p.add_argument("--statement", type=json.loads)
    p.add_argument("--acknowledge", action="append", default=[])
    p.add_argument("--notes", default="")
    p = sub.add_parser("test-review-verify")
    p.add_argument("--packet", required=True)
    p.add_argument("--decision", required=True)
    p.add_argument("--register", default=str(ROOT / "governance/reviewers/register.json"))
    p = sub.add_parser("test-review")
    p.add_argument("--credential-file")
    p.add_argument("--packet", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--verdict", action="append", default=[])
    p.add_argument("--notes", default="", help=NOTES_HELP)
    p = sub.add_parser("requirement-review")
    p.add_argument("--credential-file")
    p.add_argument("--packet", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--verdict", action="append", default=[])
    p.add_argument("--notes", default="", help=NOTES_HELP)
    p.add_argument("--withdraw", action="append", default=[], metavar="REQ_ID", help="take this requirement out for good")
    p.add_argument("--security", action="append", default=[], metavar="REQ_ID=yes|no:REASON", help="your answer whether it is security-relevant; a no needs your reason")
    p = sub.add_parser("stakeholder-map")
    p.add_argument("--credential-file")
    p.add_argument("--packet", required=True)
    p.add_argument("--out", required=True)
    p = sub.add_parser("research-catalog")
    p.add_argument("--catalog", required=True)
    q = sub.add_parser("research-depth")
    q.add_argument("--task", required=True)
    q.add_argument("--level", required=True, type=int)
    r = sub.add_parser("slice-review")
    r.add_argument("--archive", required=True)
    r.add_argument("--verdict", required=True, choices=("ACCEPTED", "REJECTED"))
    r.add_argument("--notes", required=True)
    r.add_argument("--minutes", required=True, type=float)
    r.add_argument("--credential-file")
    r = sub.add_parser("claim-check")
    r.add_argument("--job", required=True)
    r.add_argument("--verdict", required=True, choices=("PASS", "FAIL"))
    r.add_argument("--rationale", required=True)
    for x in (p, q, r):
        x.add_argument("--credential-file")
        x.add_argument("--packet", required=True)
        x.add_argument("--out", required=True)
    p = sub.add_parser("sign-again")
    p.add_argument("--credential-file")
    p.add_argument("--signed", required=True)
    p.add_argument("--out", required=True)
    p = sub.add_parser("requirement-review-verify")
    p.add_argument("--packet", required=True)
    p.add_argument("--decision", required=True)
    p.add_argument("--register", default=str(ROOT / "governance/reviewers/register.json"))
    p = sub.add_parser("reconcile")
    p.add_argument("--credential-file")
    p.add_argument("--state", required=True)
    p.add_argument("--reason", required=True)
    p.add_argument("--lost-process-charged-usd", type=float)
    p.add_argument("--out")
    p = sub.add_parser("replay-invalidation")
    p.add_argument("--credential-file")
    for a in ("--report", "--run", "--handle", "--reason", "--ref", "--out"):
        p.add_argument(a, required=True)
    p.add_argument("--defective-test", action="store_true")
    p = sub.add_parser("owner-operation")
    p.add_argument("--credential-file")
    for a in ("--project", "--capability", "--operation", "--ref", "--out"):
        p.add_argument(a, required=True)
    p.add_argument("--target", action="append", default=[], required=True)
    p.add_argument("--status")
    p.add_argument("--hours", type=float, default=24)
    p = sub.add_parser("archive-op")
    p.add_argument("--credential-file")
    for a in ("--request", "--reason", "--ref", "--out"):
        p.add_argument(a, required=True)
    p = sub.add_parser("archive-checkpoint")
    p.add_argument("--credential-file")
    for a in ("--request", "--reason", "--ref", "--out", "--checkpoints", "--register"):
        p.add_argument(a, required=True)
    p.add_argument("--generation", type=int, required=True)
    p.add_argument("--max-tail", type=int, default=0)
    p.add_argument("--reroot", action="store_true")
    p = sub.add_parser("heldout-approve")
    p.add_argument("--credential-file")
    for a in ("--request", "--reason", "--ref", "--out"):
        p.add_argument(a, required=True)
    p.add_argument("--days", type=int, required=True)
    p = sub.add_parser("allow-skip")
    p.add_argument("--credential-file")
    for a in ("--product", "--basis", "--test", "--file", "--reason", "--why-not-mandatory", "--out"):
        p.add_argument(a, required=True)
    p.add_argument("--repo", default=".", help="your checkout of the library, where you read --file")
    p.add_argument("--days", type=int, required=True)
    p = sub.add_parser("heldout-revoke")
    p.add_argument("--credential-file")
    for a in ("--approval", "--reason", "--ref", "--out"):
        p.add_argument(a, required=True)
    p = sub.add_parser("heldout-result")
    p.add_argument("--credential-file")
    for a in ("--aggregate", "--approval", "--out"):
        p.add_argument(a, required=True)
    p = sub.add_parser("export-request")
    p.add_argument("--kind", required=True, choices=("stakeholder-map", "requirement-review", "data-admission"))
    for a in ("--packet", "--runner", "--out"):
        p.add_argument(a, required=True)
    p.add_argument("--ttl-hours", type=float, default=24.0)
    p = sub.add_parser("verify-request")
    p.add_argument("--request", required=True)
    p.add_argument("--expect-digest", required=True)
    p = sub.add_parser("sign-offline")
    p.add_argument("--credential-file")
    for a in ("--request", "--expect-digest", "--out"):
        p.add_argument(a, required=True)
    p.add_argument("--verdict", action="append", default=[])
    p.add_argument("--notes", default="", help=NOTES_HELP)
    p.add_argument("--withdraw", action="append", default=[], metavar="REQ_ID", help="as for requirement-review")
    p.add_argument("--security", action="append", default=[], metavar="REQ_ID=yes|no:REASON", help="as for requirement-review")
    p = sub.add_parser("data-admission-packet")
    for a in ("--project", "--dataset-description", "--out"):
        p.add_argument(a, required=True)
    p.add_argument("--provenance", required=True, choices=("SYNTHETIC_FIXTURE", "PUBLIC"))
    p.add_argument("--dataset-source")
    p.add_argument("--dataset-licence")
    p = sub.add_parser("data-admission")
    p.add_argument("--credential-file")
    for a in ("--packet", "--out"):
        p.add_argument(a, required=True)
    p = sub.add_parser("data-admission-verify")
    p.add_argument("--statement", required=True)
    p.add_argument("--packet")
    p.add_argument("--register", default=str(ROOT / "governance/reviewers/register.json"))
    p = sub.add_parser("classifier-labels")
    p.add_argument("--credential-file")
    for a in ("--packet", "--labels", "--out"):
        p.add_argument(a, required=True)
    p = sub.add_parser("import-decision")
    for a in ("--request", "--decision", "--runner", "--register", "--ledger", "--out"):
        p.add_argument(a, required=True)
    args = ap.parse_args(argv)
    from asmh.evals.trial_resume import TrialStateError
    try:
        if args.cmd == "provision":
            until = {"expires_at": args.expires_at} if args.expires_at is not None else {}
            check_expiry(until)                                    # before a key is made
            if args.person is not None:
                check_name(args.person, "--person")
                until["person"] = args.person
            entry = {**provision(Path(args.credential_file), args.identity, args.role, algorithm=args.algorithm), **until}
            print(json.dumps(entry, indent=1, sort_keys=True))
        elif args.cmd == "prepare":
            reg = json.loads(Path(args.registry).read_text(encoding="utf-8"))
            rec = prepare_record(reg, args.task, verdict=args.verdict, review_author=args.review_author,
                                 review_ref=args.review_ref, signer_identity=args.signer,
                                 signer_key_id=args.key_id, notes=args.notes)
            _write_new(args.out, rec)
            print(f"unsigned record written to {args.out}")
        elif args.cmd == "source-review-verify":
            from asmh.evals.source_review import verify_decision
            body = verify_decision(json.loads(Path(args.decision).read_text(encoding="utf-8")),
                                   json.loads(Path(args.packet).read_text(encoding="utf-8")),
                                   ReviewerTrust(ReviewerRegister.load(Path(args.register))))
            print(json.dumps({"verified": True, "reviewer": body["reviewer"], "items": body["items"],
                              "record_id": body["record_id"], "reviewed_at": body["reviewed_at"]}, indent=1))
        elif args.cmd == "source-review":
            cred = load_credential(_cred_path(args))
            if args.wait:
                args.packet = str(await_packet(Path(args.wait)))
                args.out = str(Path(args.packet).with_name("decision.json"))
            elif not (args.packet and args.out):
                raise ValidationError("give --packet and --out, or --wait DIR")
            checked_source(Path(args.packet))      # FEVALS-01: the source shown is the packet's exact tree
            signed = source_review(cred, json.loads(Path(args.packet).read_text(encoding="utf-8")),
                                   verdicts=args.verdict, notes=args.notes, confirm=confirm)
            if Path(args.out).exists():
                raise ValidationError(f"{args.out} exists: nothing written")
            _write_new(args.out + ".partial", signed)        # a running trial reads only the complete file
            _publish_new(args.out + ".partial", args.out)
            print(f"signed source review written to {args.out}")
        elif args.cmd == "approval-review":
            signed = approval_review(load_credential(_cred_path(args)), _read_json(args.packet), verdict=args.verdict,
                                     acknowledged=args.acknowledge, notes=args.notes, confirm=confirm, statement=args.statement)
            if Path(args.out).exists():
                raise ValidationError(f"{args.out} exists: nothing written")
            _write_new(args.out + ".partial", signed)
            _publish_new(args.out + ".partial", args.out)
            print(f"signed approval decision written to {args.out}")
        elif args.cmd == "test-review-verify":
            from asmh.evals.test_review_packet import verify_decision as verify_tests
            body = verify_tests(json.loads(Path(args.decision).read_text(encoding="utf-8")),
                                json.loads(Path(args.packet).read_text(encoding="utf-8")),
                                ReviewerTrust(ReviewerRegister.load(Path(args.register))))
            print(json.dumps({"verified": True, "reviewer": body["reviewer"], "items": body["items"],
                              "candidate": body["candidate"], "reviewed_at": body["reviewed_at"]}, indent=1))
        elif args.cmd == "test-review":
            cred = load_credential(_cred_path(args))
            signed = test_review(cred, json.loads(Path(args.packet).read_text(encoding="utf-8")),
                                 verdicts=args.verdict, notes=args.notes, confirm=confirm)
            if Path(args.out).exists():
                raise ValidationError(f"{args.out} exists: nothing written")
            # a running trial reads only the complete file (it refuses a file at this name that stays malformed)
            _write_new(args.out + ".partial", signed)
            _publish_new(args.out + ".partial", args.out)
            print(f"signed test review written to {args.out}")
        elif args.cmd in ("requirement-review", "stakeholder-map", "sign-again", "research-catalog", "research-depth", "claim-check"):
            cred = load_credential(_cred_path(args))
            packet = json.loads(Path(args.signed if args.cmd == "sign-again" else args.packet).read_text(encoding="utf-8"))
            if args.cmd == "requirement-review":
                signed = requirement_review(cred, packet, verdicts=args.verdict, notes=args.notes, confirm=confirm,
                                            withdraw=args.withdraw, security=args.security)
            elif args.cmd == "sign-again":
                from asmh.req.api import sign_again
                signed = sign_again(packet, cred, confirm)
            elif args.cmd == "stakeholder-map":
                signed = stakeholder_map(cred, packet, confirm=confirm)
            elif args.cmd == "research-catalog":
                import yaml
                signed = research_decision(cred, packet, decision="CATALOG", confirm=confirm,
                                           content=yaml.safe_load(Path(args.catalog).read_text(encoding="utf-8")))
            elif args.cmd == "claim-check":
                signed = research_decision(cred, packet, decision="CLAIM_CHECK", confirm=confirm,
                                           content={"job_id": args.job, "verdict": args.verdict, "rationale": args.rationale})
            else:
                signed = research_decision(cred, packet, decision="DEPTH", confirm=confirm,
                                           content={"task_id": args.task, "level": args.level})
            if Path(args.out).exists():
                raise ValidationError(f"{args.out} exists: nothing written")
            _write_new(args.out + ".partial", signed)       # the controller reads only the complete file
            _publish_new(args.out + ".partial", args.out)
            print(f"signed {args.cmd} written to {args.out}")
        elif args.cmd == "slice-review":
            from asmh.evals.slice_archive import REVIEW
            out = Path(args.archive) / REVIEW
            if out.exists():
                raise ValidationError(f"{out} exists: nothing written")
            _write_new(str(out), slice_review(load_credential(_cred_path(args)), Path(args.archive), verdict=args.verdict,
                                              notes=args.notes, minutes=args.minutes, confirm=confirm))
            print(f"signed slice review written to {out}")
        elif args.cmd == "data-admission-packet":
            dataset = {"description": args.dataset_description,
                       **({"source": args.dataset_source} if args.dataset_source else {}),
                       **({"licence": args.dataset_licence} if args.dataset_licence else {})}
            packet = data_admission_packet_of(_read_json(args.project), provenance=args.provenance, dataset=dataset)
            _write_new(args.out, packet)
            print(json.dumps({"data_admission_packet": args.out, "project_id": packet["statement"]["project_id"],
                              "statement_digest": packet["statement_digest"]}, sort_keys=True))
        elif args.cmd == "data-admission":
            cred = load_credential(_cred_path(args))
            signed = data_admission(cred, _read_json(args.packet), confirm=confirm)
            _write_new(args.out, signed)
            print(f"signed data-admission statement written to {args.out}: transfer only this file to the plane")
        elif args.cmd == "data-admission-verify":
            from asmh.core.api import check_data_packet, verify_data_statement
            expect = check_data_packet(_read_json(args.packet)) if args.packet else None
            body = verify_data_statement(_read_json(args.statement),
                                         ReviewerTrust(ReviewerRegister.load(Path(args.register))), expect=expect)
            print(json.dumps({"verified": True, "project_id": body["project_id"], "provenance": body["provenance"],
                              "attested_by": body["attested_by"], "attested_at": body["attested_at"]}, indent=1))
        elif args.cmd == "owner-operation":
            _write_new(args.out, owner_operation(load_credential(_cred_path(args)), args, confirm=confirm))
            print(f"signed owner operation written to {args.out}: put it into the plane's owner-operations directory")
        elif args.cmd == "export-request":
            from asmh.evals import owner_decision as OD
            req = OD.build_request(args.kind, _read_json(args.packet), runner=args.runner,
                                   ttl_s=int(args.ttl_hours * 3600))
            _write_new(args.out, req)
            s = OD.check_request(req, expect_digest=None)
            print(json.dumps({"owner_decision_request": args.out, "request_id": s["request_id"],
                              "request_digest": s["request_digest"], "expires_at": s["expires_at"]}, sort_keys=True))
        elif args.cmd == "verify-request":
            from asmh.evals import owner_decision as OD
            s = OD.check_request(_read_json(args.request), expect_digest=args.expect_digest)
            print("\n".join(OD.summary_lines(s)))
            print(json.dumps({"verified": True, **s}, indent=1, sort_keys=True))
        elif args.cmd == "sign-offline":
            from asmh.evals import owner_decision as OD
            req = _read_json(args.request)
            s = OD.check_request(req, expect_digest=args.expect_digest)
            cred = load_credential(_cred_path(args))
            from asmh.evals.reviewers import SSH_ED25519
            if cred.algorithm != SSH_ED25519:
                raise PolicyDenied("offline owner decisions are signed with an SSH-ED25519 key: the runner verifies "
                                   "with the public register alone (an HMAC key would have to be on the runner)")
            ask = OD.confirm_with_request(s, confirm)
            if req["kind"] == OD.DATA_ADMISSION:          # CR-0029: the owner's signed data-admission statement
                inner = data_admission(cred, req["packet"], confirm=ask)
            elif req["kind"] == OD.REQUIREMENT_REVIEW:
                inner = requirement_review(cred, req["packet"], verdicts=args.verdict, notes=args.notes, confirm=ask,
                                           withdraw=args.withdraw, security=args.security)
            else:
                inner = stakeholder_map(cred, req["packet"], confirm=ask)
            _write_new(args.out, OD.seal(req, inner, cred))
            print(f"signed owner decision for request {s['request_id']} written to {args.out}: transfer only this "
                  "file to the runner and run import-decision there")
        elif args.cmd == "import-decision":
            from asmh.evals import owner_decision as OD
            reg = Path(args.register)
            if not reg.is_file():
                raise ValidationError(f"--register {reg}: no reviewer register (fail closed)")
            # CP24-03: verification, the output check, the journal and the delivery are one durable step; a failure
            # after the journal leaves it pending and the exact same command completes it (nothing is burned)
            req, env = _read_json(args.request), _read_json(args.decision)
            trust = ReviewerTrust(ReviewerRegister.load(reg))
            try:
                OD.import_decision(req, env, trust, runner=args.runner, ledger=args.ledger, out=args.out)
            except OSError as e:
                print(f"FAILED: the import did not complete ({type(e).__name__}: {e}); nothing is final: run the "
                      "same command again with the same decision file", file=sys.stderr)
                return 2
            print(f"owner decision imported (verified, delivered, used once) to {args.out}")
        elif args.cmd == "requirement-review-verify":
            from asmh.req.api import verify_review_decision
            packet = json.loads(Path(args.packet).read_text(encoding="utf-8"))
            body = verify_review_decision(json.loads(Path(args.decision).read_text(encoding="utf-8")),
                                          ReviewerTrust(ReviewerRegister.load(Path(args.register))),
                                          project_id=packet["project_id"], review_id=packet["review_id"],
                                          set_digest=packet["set_digest"], binding=packet["binding"],
                                          items=list(packet["items"]))
            print(json.dumps({"verified": True, "reviewer": body["reviewer"], "verdicts": body["verdicts"],
                              "review_id": body["review_id"], "reviewed_at": body["reviewed_at"]}, indent=1))
        elif args.cmd == "replay-invalidation":
            signed = replay_invalidation(load_credential(_cred_path(args)),
                                         json.loads(Path(args.report).read_text(encoding="utf-8")), run=args.run,
                                         handle=args.handle, reason=args.reason, ref=args.ref,
                                         defective_test=args.defective_test, confirm=confirm)
            _write_new(args.out, signed)
            print(f"signed replay invalidation written to {args.out}: add it to the entries of "
                  "evals/replay/invalidated.json")
        elif args.cmd == "archive-op":
            req = json.loads(Path(args.request).read_text(encoding="utf-8"))
            signed = archive_op(load_credential(_cred_path(args)), req, reason=args.reason, ref=args.ref,
                                confirm=confirm)
            _write_new(args.out, signed)
            print(f"signed archive-authority operation written to {args.out}: run the step on the runner with --yes "
                  "--authorization FILE (or --first-bootstrap --authorization FILE)")
        elif args.cmd == "archive-checkpoint":
            req = json.loads(Path(args.request).read_text(encoding="utf-8"))
            signed = archive_checkpoint(load_credential(_cred_path(args)), req, generation=args.generation,
                                        max_tail=args.max_tail, reason=args.reason, ref=args.ref, confirm=confirm,
                                        checkpoints=_governance_checkpoint_list(args.checkpoints),
                                        trust=ReviewerTrust(ReviewerRegister.load(Path(args.register))),
                                        reroot=args.reroot)
            _write_new(args.out, signed)
            print(f"signed archive chain checkpoint written to {args.out}: add it to the \"checkpoints\" list of "
                  "governance/archive-chain-checkpoints.json on governance/phase1-controls")
        elif args.cmd == "allow-skip":
            from asmh.verify import allowed_skips as SK
            cred = load_credential(_cred_path(args))
            basis = json.loads(Path(args.basis).read_text(encoding="utf-8"))      # `allowance_for` of the run that reported the skipped test
            listed = subprocess.run(["git", "-C", args.repo, "ls-files", "-z"], capture_output=True, text=True, check=True).stdout
            body = SK.allowance(json.loads(Path(args.product).read_text(encoding="utf-8")), for_basis=basis, test=args.test, file=args.file,
                                files=[f for f in listed.split("\0") if f], root=Path(args.repo), reason=args.reason, why_not_mandatory=args.why_not_mandatory,
                                days=args.days, credential=cred)
            _write_new(args.out, SK.sign(body, cred, lambda text: confirm(SK.shown(basis) + "\n" + text)))
            print(f"signed allowance written to {args.out}: add it to native.allowed_skips of the product configuration")
        elif args.cmd in ("heldout-approve", "heldout-revoke", "heldout-result"):
            from asmh.evals import heldout_approval as HA
            cred = load_credential(_cred_path(args))
            read = lambda p: json.loads(Path(p).read_text(encoding="utf-8"))  # noqa: E731
            if args.cmd == "heldout-approve":
                signed = HA.sign_approval(cred, read(args.request), days=args.days, reason=args.reason, ref=args.ref, confirm=confirm)
                where = f'the "approvals" list of {HA.APPROVALS_GOVERNANCE_PATH} on governance/phase1-controls'
            elif args.cmd == "heldout-revoke":
                signed = HA.sign_revocation(cred, read(args.approval), reason=args.reason, ref=args.ref, confirm=confirm)
                where = f'the "revocations" list of {HA.APPROVALS_GOVERNANCE_PATH} on governance/phase1-controls'
            else:
                signed = HA.sign_result(cred, read(args.aggregate), read(args.approval), confirm=confirm)
                where = "the qualification evidence (keep the raw result private)"
            _write_new(args.out, signed)
            print(f"signed record written to {args.out}: add it to {where}")
        elif args.cmd == "reconcile":
            out = Path(args.out or Path(args.state) / "reconciliation.json")
            if out.exists():
                raise ValidationError(f"{out} exists: nothing written")
            signed = reconcile(load_credential(_cred_path(args)), Path(args.state), reason=args.reason,
                               lost_process_charged_usd=args.lost_process_charged_usd, confirm=confirm)
            _write_new(str(out) + ".partial", signed)        # a resume reads only the complete file
            _publish_new(str(out) + ".partial", out)
            print(f"signed trial reconciliation written to {out}")
        elif args.cmd == "sign":
            cred = load_credential(_cred_path(args))
            rec = json.loads(Path(args.record).read_text(encoding="utf-8"))
            _write_new(args.out, sign_record(rec, cred, confirm))
            print(f"signed record written to {args.out}")
        elif args.cmd == "verify":
            reg = json.loads(Path(args.registry).read_text(encoding="utf-8"))
            held = [load_credential(_cred_path(args))] if (args.credential_file
                                                           or os.environ.get("ASMH_REVIEWER_CREDENTIAL_FILE")) else []
            trust = ReviewerTrust(ReviewerRegister.load(Path(args.register)), held)   # SSH-ED25519: register only
            att = verify_record(json.loads(Path(args.record).read_text(encoding="utf-8")), reg, trust)
            print(f"VERIFIED {att.verdict} task_digest={att.task_digest} tests={len(att.tests)} "
                  f"signer={att.reviewer} author={att.review_author}")
        elif args.cmd == "protocol-review":
            rec = protocol_review(load_credential(_cred_path(args)), decision=args.decision,
                                  decision_ref=args.decision_ref, protocol_path=args.protocol, confirm=confirm, scope=[run_scope(x) for x in args.scope])
            _write_new(args.out, rec)
            print(f"signed protocol review written to {args.out}")
        elif args.cmd == "audit-resolution":
            split = lambda v: [x for x in v.split(",") if x]      # noqa: E731
            rec = audit_resolution(load_credential(_cred_path(args)),
                                   completion=json.loads(Path(args.completion).read_text(encoding="utf-8")),
                                   decision=args.decision,
                                   evidence=json.loads(Path(args.evidence).read_text(encoding="utf-8")),
                                   outcome=args.outcome, revalidated=split(args.revalidated), confirm=confirm)
            _write_new(args.out, rec)
            print(f"signed audit resolution written to {args.out}")
        elif args.cmd == "audit-completion":
            rec = audit_completion(load_credential(_cred_path(args)),
                                   sheet=json.loads(Path(args.sheet).read_text(encoding="utf-8")), confirm=confirm)
            _write_new(args.out, rec)
            print(f"signed audit completion written to {args.out}")
        elif args.cmd == "qualification-evidence":
            import yaml
            proto = yaml.safe_load(Path(args.protocol).read_text(encoding="utf-8"))
            cred = load_credential(_cred_path(args))
            if args.run_id is not None and args.artifact_id is not None:
                run = _gh_run(args.repository, args.run_id)
                art = _gh(f"repos/{args.repository}/actions/artifacts/{int(args.artifact_id)}")
                archive = _gh(f"repos/{args.repository}/actions/artifacts/{int(args.artifact_id)}/zip", binary=True)
            elif args.run_json and args.artifact_json and args.artifact_zip:
                run = json.loads(Path(args.run_json).read_text(encoding="utf-8"))
                art = json.loads(Path(args.artifact_json).read_text(encoding="utf-8"))
                archive = Path(args.artifact_zip).read_bytes()
            else:
                raise ValidationError("give --run-id and --artifact-id, or --run-json, --artifact-json and "
                                      "--artifact-zip")
            rec, report = qualification_evidence(cred, protocol=proto, slice_id=args.slice, item=args.item, run=run,
                                                 artifact=art, archive=archive, repository=args.repository)
            _write_new(args.out, rec)
            _write_new(args.report_out, report)
            print(f"signed qualification evidence ({rec['body']['result']}) written to {args.out}")
        elif args.cmd == "classifier-labels":
            rec = classifier_labels(load_credential(_cred_path(args)), _read_json(args.packet),
                                    _read_json(args.labels), confirm=confirm)
            _write_new(args.out, rec)
            print(f"signed classifier labels ({len(rec['body']['labels'])}) written to {args.out}")
        elif args.cmd == "revoke":
            path = Path(args.register)
            new = ReviewerRegister.load(path).revoke(args.key_id, args.reason)
            path.write_text(json.dumps(new.dump(), indent=1, sort_keys=True) + "\n", encoding="utf-8")
            print(f"revoked {args.key_id}")
        elif args.cmd == "person":
            print(state_person(Path(args.register), args.person, identity=args.identity, key_id=args.key_id))
    except (PolicyDenied, ValidationError, TrialStateError, FileExistsError, FileNotFoundError) as e:
        print(f"REFUSED: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
