# The four required checks block a merge into governance/phase1-controls (demonstration, 28 December 2026)

The rule is the ruleset "governance checks" (id 30718182, active, no bypass list): a pull request into `governance/phase1-controls` merges only when
`contract-validator`, `ajv-differential`, `eval-corpus` and `formal`, each with the ending ` [into governance/phase1-controls]`, passed on a head that is
up to date. `governance-record` is required by the branch protection, which holds for administrators too.

Seen on pull request 120, commit 7a09b7e36452660f5193905563d08de42fdb736b, which the owner had approved and whose merge was set to happen by itself:

| Time (UTC) | What was tried or read | Answer of GitHub |
|---|---|---|
| 18:28:27 | state of the request while `eval-corpus` and `formal` still ran and the others had passed | `blocked`, not merged |
| 18:47 | a merge by the request's own account, through the API, for exactly this commit | refused, 405: "Repository rule violations found. 4 of 4 required status checks are expected." |
| 18:49 | the same again, after one of the four had run and passed once more in the older run | refused with the same words |

So the four checks block also the account that opened the request, and they block when GitHub does not find their results.

## Why it was refused although all four had passed

The four passed on this commit between 18:27 and 18:35. The owner's approval line was then written into the description. An edit of the text starts the
workflow `ci` once more, and that run skips its jobs, because nothing changed. GitHub looks only at the newest run of a workflow for a pull request, and
the newest one has no results under the required names. The error is on the safe side: a finished request waits, an unfinished one does not get in.

## What follows

1. No rule and no workflow is changed here.
2. From now on the approval line is written before the commit is pushed to the request, or the request is opened with it. The run of that push is then the newest
   one. After it the description is not edited.
3. A correction of the workflow (an edit of the text starts no run of `ci`) needs a governance request of its own. It is not urgent.
