# Avoid list: rules for implementing, and mistakes we already know

Drawn from the 460 findings of the internal review of phases 0 to 2 (26 and 27 December 2026). Valid for all phases.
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
10. If the same rule needs a third patch, change its structure instead.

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

## Permanent tests to add (cheap, no model call)

1. Table test for all readers of signed or protected files: absent, empty, cut off, unreadable, dated ahead (kinds 6, 7).
2. A register of clock uses, like the register of positive decision sites (kind 5).
3. A script that reverts a commit's product files and expects its new tests to fail (kind 8).
4. One list of all paid drivers with the checks each must make before its first call (kind 16).
5. One table test for persons, roles, expiry and revocation (kind 17).
