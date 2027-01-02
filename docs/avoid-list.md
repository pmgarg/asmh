# Avoid list: rules for implementing, and mistakes we already know

Drawn from the more than 600 findings of the internal review of phases 0 to 2 (26 and 27 December 2026). Last change: 27 December, 23:55 UTC, kinds 23 to 42 from rounds 12 to 33 and the final review. Valid for all phases.
Read it before a fix or a new feature. Run the matching probes on your own work before handing it over.

## Rules for implementing

1. Before code, read the requirement, its acceptance test and the design section. Name their ids in the handover.
2. Build what they say. Where they are unclear, conflict or cannot be met, raise it. Never guess, never do less silently.
3. Write the negative tests from the requirement, not from the code: absent, empty, unreadable, too old, dated ahead, altered, too large, repeated, by the wrong person, crash in between.
4. For every check, say what it trusts and who can write that. If the checked party can write it, it is no check.
5. Every refusal has a way on: who is told, what they must do, and a test that the work then continues.
6. Test both directions: the wrong thing is refused AND ordinary honest work passes. Use examples you did not write the rule for.
7. Show it on the composed plane with its real parts, not only as a unit. A wrong product must never end DONE, a right one must.
8. Take the fix out: the new test must fail. Never let a test invent a field or a state the product never produces.
9. Search for the same pattern everywhere (both trees, tools, workflows, tests) before handing over.
10. If the same rule needs a third patch, change its structure instead: say what is CERTAIN and make all else a question. Never lengthen a list of what may go wrong ("at most N" was patched six times that way).
11. A stricter check is new code: run every right product and honest example of the earlier rounds again before handing it over. Four late faults were caused by the fix before them.

In the handover: requirement and design ids, the numbers of the kinds below that you checked, and how.
Reviewers judge against the same ids, look at the change and its class, and keep one open part for kinds that are not on this list. The last check of a joined version stays complete.

## Kinds that came back after a fix (check these first)

| # | Mistake | Right way | What catches it |
|---|---|---|---|
| 1 | **Words, names or shapes read as meaning** (deny rules, coverage, test analysis, security trigger, list views). Each patch refused honest work or let a wrong one pass. | Decide only what is certain. Ask for a declaration (design, manifest) instead of guessing. All else is a named question to a person, never a silent pass or a hard refusal. | Two corpora per rule, honest and wrong, with unseen examples. *Permanent:* `tests/dev/data/*_cases.json`; add every reviewer probe there. |
| 2 | **Weak tests or wrong products pass** (loose comparison, only the last answer, amount at the bound). | A test must fail on a product with exactly that fault. | Run it against a wrong product, composed. *Permanent:* one wrong product per rule in the composed tests. |
| 3 | **Honest work is refused** (helper functions, fixtures, negative numbers, retry loops, own conftest). | Refuse only with proof. The message names the line and a form that is accepted. | The honest corpus must stay at 0 refused. *Permanent:* the same corpus files. |
| 4 | **A decision never clears.** After a no, an expiry, a revocation or a replaced check, nobody can go on. | Draw all ends of each question: yes, no, silence, expired, revoked, replaced, nobody has the role. | One composed test per end. *Permanent:* `test_every_kind_of_question_has_an_answer_route_or_a_stated_end`. |
| 5 | **Clocks.** The plane's clock and the machine's clock mixed; clock jumps; dates in the future. | One named clock per rule. Destroy nothing when the clock is in doubt. A date ahead is an error that is told, not a silence. | Clock ahead, back, jump and restart. *Permanent, to add:* a check that lists every use of the time functions with its clock. |
| 6 | **"Could not be read" taken as "nothing there"** (folder, register, hold, log, key file, empty reply). | Three results: there, not there, unreadable. Unreadable stops the dangerous step and is told. | Cut-off file, no permission, missing folder, half-copied file. *Permanent, to add:* one table test over all readers of signed files. |
| 7 | **One bad file, trial or call stops all others** (backups, jobs, reports). | Contain it, go on with the rest, fail at the end with names. | One broken item among three. *Permanent:* the same table test. |
| 8 | **A regression test that proves nothing**: passes without the fix, or always fails. | Rule 8, plus a control with an honest input. | Revert the fix in a scratch copy. *To add:* a script that does this for the tests of a commit. |
| 9 | **A check compares something with a copy the same party can write** (register with itself, own report, name of a branch or tag). | Compare with a protected source: the merged line, a signature, another process. Full ref names. | Try to forge it as the checked party. |
| 10 | **Uncertain provider results**: refusals booked as spend, lost answers as success, outages graded as 0. | Four outcomes: measured, refused at 0, lost at maximum, never sent. No score without an answer. | 401, 413, 429, 500, 529, cut stream, no network, no credit, each at the first and the fifth call. |

## Other known kinds

| # | Mistake | Right way | What catches it |
|---|---|---|---|
| 11 | **State of a dead process**: locks, reservations, sessions, half-written files. | Bind it to its owner, write whole files or none, define the restart. | Kill at each step, then start again. |
| 12 | **Spend or counts lost or doubled** at a crash, a resume or two processes. | One settled record per call; the report equals the ledger. | Compare both after a crash at each step. |
| 13 | **Output, time or memory without a bound**, or a bound that a normal case hits. | A limit for each, measured on the largest honest case, with a clear result when it is hit. | Endless output, a pipe, a huge file; and the largest real task. |
| 14 | **Trusted code runs or reads what an agent wrote** (git settings, attributes, conftest, compiled files, links, nested repositories). | Read committed bytes with settings of our own; never run in or under them. | A planted file of each sort. *Permanent:* the list of places in `areas/P0A.md` as a test. |
| 15 | **Candidate and grader, or trial and signer, share a process or a user.** | Own process, own system user, keys never in reach of the checked side. | Another program of the same account tries it. |
| 16 | **Test keys or test parts in a protected run**; a paid path without the owner's signature. | The start refuses unless the protected parts are named and shown. | *Permanent:* one test over all drivers that can spend. |
| 17 | **Author approves own work**; key names taken for people; expired or revoked keys accepted. | Compare persons, roles, end date and revocation in one shared function. | Each role with own work, expired, revoked, other spelling. *Permanent:* that function's table test. |
| 18 | **A signature or approval covers more than was shown** (later versions, other inputs, other budget). | Bind version, scope, input and digest. Show everything that is covered. | Change one bound thing at a time. |
| 19 | **A text claims more than the code does.** | Read each sentence as a test. Limits stand in the clause, not in a footnote. | One check per sentence before it goes to the owner. |
| 20 | **A join loses lines, or a shared file breaks the other phase**; a green CI name without its check. | Compare the joined file with each side. Run the other phase's tests for shared files. | *Permanent:* `test_import_contract.py`, the name evaluator for `ci.yml`. |
| 21 | **It holds only for root**: closed files (mode 000, 0555), another uid, no global Git identity. Our cloud machines run as root and hide it. | The controller is an ordinary user. Open what a candidate closed before reading, moving or removing it. | Run the affected tests once as an ordinary user, for example `setpriv --reuid=1001`. |
| 22 | **One thing hides another in a test or an exploration**: every change works on the same record, the order of names decides. | A fresh start for each change. | Rename the operation, turn the order round: the verdict must stay. |
| 23 | **One number used for two things**: one run's allowance taken for the trial's whole budget, earlier spend subtracted twice. | Name each amount by what it covers (whole trial, this generation, one task). At each use say which one is needed. | Stop and resume after 0, 1.5, 2.5, 4 and 4.9 of 5. |
| 24 | **One decision asks twice**: the clock, a service or a file is read again within one round, and the two answers differ (a pause that ends in between; an unanswered question followed by an answered one). | Read once at the start of the round and pass the answer on. | Let the answer change between the two reads; let one read fail. |
| 25 | **A step with administrator rights trusts what an ordinary user can write**: the current folder, a path out of a packet, a key file named in the user's settings, a link, code from the user's checkout. | Root runs its own copy with `-I` and `cwd=/`, takes paths and keys only from root's files, follows no link. No sudo command is put together from data. | Plant a file, a link, a setting and a hostile packet as the user, then follow the guide. |
| 26 | **A key or right given once is not taken back**: made as the wrong user and handed over later; an early copy or open handle stays good. | Make it new as the right owner. Replace it, don't hand it over. | Copy and open it before the change, use both after it. |
| 27 | **A restore forgets**: what was destroyed, revoked, reinstated, counted or spent after the backup. | Compare with a record outside the backup before going on, name what is missing, let the order be given again. | Backup, then each kind of order and work, then restore each part and all parts. |
| 28 | **An outage or a lost process counts as a result**: a restart costs an attempt, a server that never came up counts as "the test fails", a trial's work is lost with the job. | Only a finished run with its own report is a result. Everything else is repeated or told, and can go on. | Kill or delay every partner once and twice at each step. |
| 29 | **The checked side names its own basis**: version compared with the caller's own number, scope, start command, dependency files, who the person is. | The checker takes it from its own store or from signed or committed bytes; otherwise the text says openly that it is taken on trust. | Send another value for each field. |
| 30 | **Secrets or records stay after the end**: review packets, work folders, holes, leftovers of a killed run, files of another user. | One list of all places for each kind of content; the end goes through the list and says what is left. | Shred, revoke, expire and kill, then search the whole disk for a known word. |
| 31 | **A test's stand-in is out of date**, or a test is skipped where it matters (needs root, Docker or KVM). | A stand-in has the real call's arguments and answers. A skip is red in the required check. | Run changed tests in a clean clone, as root and as an ordinary user. |
| 32 | **The same state is judged in several places**, each with its own rule (is this experiment still wanted, is this task done, is somebody waiting): one place lets go, another waits for ever. Took four rounds for research experiments and for the owner's no. | One function names the state (at work, waiting for a named event until a time, over); scheduler, gates, reviews, conductor and reports all ask it. "Over" ends the task at once, with its reason. | A table of every state times every reader; drive each to its end in a composed trial. |
| 33 | **A guard whose cure nobody asks for**: a stage waits for an approval, a record or a new version, and no code requests it, or the no to it opens nothing (research decision with a stated limitation, a claim that is not supported, an old interface contract, the owner's no to a mapping). Four of the ten serious findings of the final review. | For every condition of a stage: which task is opened, or which person is asked by name, on missing, on no and on failure. | One table of all conditions with their cure; a test fails for a condition without one. |
| 34 | **Two writes with a stop between them, and the repeat passes over the second** (merge and baseline, report and its record, claim check and ledger, plan and cancel). | One transaction, or the next round finishes the open half by itself. | Stop the process after each write of the step, start again, and compare with a run without a stop. |
| 35 | **Time that grows with the square**: a pattern with `.*` between two words, a repetition inside a repetition, one search over the whole file (or all files) per item. Python stops the whole plane meanwhile. | One pass, a table, or two linear searches; a length limit before the search; an agent's own pattern runs only in a child process with a time limit. | The worst text at 100 KB and at 1 MB: ten times the size, about ten times the time. A new reader of an agent's text gets a row in `tests/dev/test_long_agent_texts.py`; an agent's sentence is bounded where it comes in (`sched.proposals.too_long`). |
| 36 | **"Not PASS" mixes two things**: a wrong answer called undecided (nobody repairs it), or an undecided one called failed (a right product is repaired). Also a verdict read from the words of its own reason. | Decide from the verdict fields. An answer that arrived and is wrong is FAIL; an answer that never came is UNVERIFIABLE; each has its own way on. | 500, empty body, missing field, time-out, dead service: verdict and next step for each. |
| 37 | **Folding loses things**: rows put into a map by id (doubled rows vanish), a name cut short or changed in case used as an id (two become one). | Count before folding; compare the finished ids and add a digest when one is taken. | Each row twice; two names equal in the first 60 characters, and in small letters. |
| 38 | **A revision forgets what the old version carried**: the owner's answer, a rewritten constraint, a new signature, a startup setting an old test needs. | List what a new version must carry or withdraw by name; refuse a silent loss. | Revise once with one part left out; what does the next stage see? |
| 39 | **A failure after the main thing is done costs the main thing**: a log line, a clean-up or a reload fails, and the paid answer, the passed grade or the store is lost. | Load beside and swap only on success; report a failed log line or clean-up, keep the result. Reserve money only after everything local is read. | Let the last step fail (full disk, slow `docker rm`, unreadable key). |
| 40 | **A service lives but no longer serves**: a dead helper process, an ended accept loop, a leftover socket, a job marked "running" for ever; the health check asks only whether it was started. | Health means one real question answered; start again by itself; every mark is released in `finally`. | Kill the helper, let `accept` fail once, raise between mark and work; then ask twice. |
| 41 | **Not recognised taken as "did not happen"**, or a published field that no code reads: the refusal then names the wrong thing. | Unknown is a question that names the place; every field of a published schema is read or refused by name. | A launcher in front of the command; each optional schema field filled once. |
| 42 | **A set-up tool makes new what it cannot read**: formats a volume, replaces a damaged settings file, leaves a half-made file that blocks the next try. | Create only what this very run made; stop at anything unreadable and name the way on; build beside, then rename. | Damaged file, damaged volume, Ctrl-C at each prompt, then run it again. |

## The 89 findings of the final review by kind (27 December)

| Kinds | Findings |
|---|---|
| 4, 33 | FR-02-2, FR-02-3, FR-02-6, FR-03-1, FR-03-2, FR-03-4, FR-07-5, FR-13-4, FR-13-8, FR-15-4 |
| 34, 11 | FR-01-7, FR-02-1, FR-05-4, FR-05-5, FR-08-5, FR-13-5, FR-18-1, FR-18-2, FR-17-5, FR-16-3 |
| 13, 35 | FR-01-2, FR-11-3, FR-13-1, FR-13-2, FR-13-3, FR-13-7, FR-14-4, FR-15-1, FR-15-3, FR-16-2, FR-07-3, FR-06-6 |
| 36, 28 | FR-06-1, FR-06-2, FR-07-4, FR-18-3, FR-18-4, FR-09-1, FR-13-9, FR-10-3, FR-11-1 |
| 37 | FR-06-3, FR-14-2 |
| 38 | FR-04-6, FR-04-7, FR-04-8 |
| 39, 6 | FR-01-1, FR-07-1, FR-10-6, FR-10-7, FR-11-4, FR-11-5, FR-11-7, FR-04-1, FR-12-2 |
| 40, 7 | FR-01-8, FR-05-3, FR-11-6, FR-12-1, FR-08-1 |
| 1, 41 | FR-04-3, FR-04-4, FR-08-2, FR-08-3, FR-13-10a, FR-14-1, FR-14-3, FR-15-2 |
| 42, 6 | FR-17-1, FR-17-2, FR-17-3 |
| 3 | FR-05-2, FR-06-4, FR-06-5, FR-07-2, FR-10-1, FR-10-2, FR-01-4 |
| 9, 14, 29 | FR-03-3, FR-04-2, FR-16-1, FR-01-3 |
| 15, 16, 30 | FR-04-5, FR-05-1, FR-16-5, FR-16-8, FR-17-4 |
| 27, 20 | FR-11-2, FR-09-2 |

Three faults of the first fixes, so that they are not made again: a file written into the workspace while a command runs is found by that command's own search; a rule for the product's answers also hit the database check; a clause promised "every file" where the tool finds only names written as plain text.

## Permanent tests that exist now

Readers of protected files (`test_protected_readers.py`), uses of the clock (`test_clock_register.py`), fix taken out (`tools/check_tests_prove_fix.py`), every start that can spend (`test_every_paid_start.py`), persons and roles (`test_one_person.py`), documented administrator commands (`test_ybb_owner_commands.py`), copies that write holes out (the register of plain copies), decision sites (`test_registers.py`). Add a row there with each new reader, clock use, start or copy.
