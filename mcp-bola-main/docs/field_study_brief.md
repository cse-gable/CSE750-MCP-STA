---
title: "Field study: what happened when we ran our rules on real MCP servers"
subtitle: "Brief for the team (CSE 750, NL-MCP-STA)"
geometry: margin=0.85in
fontsize: 11pt
---

## The short version

Until now every result in our report came from test cases we wrote ourselves. We ran
the detectors, unchanged, on hundreds of real open-source MCP servers to see whether
those results hold up. **They don't.** On real code only about **1 alert in 15 is a
real bug**. We can say exactly why, and that explanation is now the most interesting
part of the paper.

## What we did

1. **Found servers.** We searched GitHub for Python MCP servers whose tools take ID-like
   parameters (`user_id`, `tenant_id`, ...) and found **7,012 repositories**.
2. **Scanned them overnight.** In 9 hours we downloaded 637 of them. We ran our three
   detectors on **366**: the lab's Semgrep rules, our Semgrep rules and our CodeQL
   query. That is 47 million lines of code. We only read code and never ran any of it.
3. **Checked a random sample.** There were far too many alerts to check them all, so
   we picked **60 at random**. AI agents read the source of each against a written
   rubric to decide whether it is a real bug. We still need to spot-check those
   labels ourselves.
4. **Tested known real bugs.** We took two real, already-fixed authorization bugs in
   Python MCP servers and checked whether our detectors flag the version before the
   fix.

## What we found

| Question | Answer |
|---|---|
| How many alerts? | About **69,000**, a median of 87 per repository. That is more alerts than tools. |
| How many are real bugs? | **4 of 60 sampled (6.7%)**, with a 95% confidence interval of 2.6–15.9%. |
| Is it better when CodeQL and Semgrep agree? | **No.** Every group scored 1 real bug out of 15. |
| Do we catch known real bugs? | **0 of 2.** We miss the Langflow CVE (CVE-2026-105699) completely, and our alerts on the other one don't change after the fix. |

### Why so many false alarms (56 of 60)

- **23: the check was there, but we didn't see it.** Real servers get the current
  user from a login token or a "claims" object. Our detectors only recognise
  `current_principal()`, the name used in our test cases. When they can't see who
  the user is, they can't recognise a permission check either, so they flag
  everything.
- **19: there is no "other user".** Many MCP servers run on one person's laptop with
  that person's own credentials. This kind of bug needs two users, so it can't exist
  there.
- **10: not really an object ID,** or not an MCP tool at all.
- **4: an outside service checks permissions itself,** for example a GitHub or AWS
  API called with the user's own token.

### The real bugs

We found three real authorization bugs in MCP tools, and a fourth in an ordinary web
API route:

- a multi-tenant SaaS
- a knowledge-base server
- an unauthenticated server that trusts a caller-supplied organisation ID

**We do not name these projects anywhere public until their owners have been told.**

## Follow-up: telling the detectors the facts they assume

Our detectors silently assume three things the benchmark always gives them: who the
user is (`current_principal()`), that there is more than one user, and that requests
come in through `@mcp.tool`. We let AI agents write those facts down for each of the
51 sampled repositories, **without showing them our alerts or labels**, and re-ran
the detectors.

| | Before | With the facts |
|---|---|---|
| Real bugs kept | 4 of 4 | **4 of 4** |
| Precision on the 60 alerts | 6.7% | **11.4%** |
| Median alerts per repository (these 51) | 192 | **29** |
| False alarms on single-user servers | 19 | **1** |
| "The check was there" false alarms | 23 | 22 |
| Known real fixes told apart (CodeQL) | 0 of 2 | **2 of 2** |

- **Saying whether a server has more than one user is the biggest win.** It removes
  almost every single-user false alarm and 85% of the alert volume, and loses no
  real bug.
- **Saying who the user is fixes recall, not precision.** With it, CodeQL flags the
  Langflow CVE and the memory-server bug before the fix and stops flagging them
  after. Without it, it flags both versions.
- **It does not fix the "check was there" false alarms.** Real servers write the
  check as a database query filtered by owner, or in a helper that returns an
  already-checked object. Our detectors don't recognise those shapes even when they
  know who the user is. That is now the main limit.

## What it means for the paper

The story is now:

> Our detectors work on the benchmark because the benchmark quietly supplies a
> specification (who the user is, whether there are several, where requests come
> in) and uses only two shapes of permission check. Real servers supply neither.
> Writing the specification down per repository fixes alert volume and recall on
> real fixes; recognising real-world check shapes is the next step.

It answers RQ2 ("why do the tools fail?") with measured evidence and a tested fix,
and removes the biggest weakness a grader would have pointed out: that we only
tested our own examples.

## What changed in the report

- New **RQ4** ("do the results transfer?") and a short thesis paragraph in the
  introduction.
- New **Table 3** in RQ2: what the benchmark supplies, what real servers do instead,
  how many false alarms each gap causes, and what the specification fixes.
- **Section 7** (field study) now ends with **7.1, Supplying the Specification**.
- The **abstract, discussion, future work and conclusion** are rewritten around the
  two gaps (specification and check shapes).
- **Red text** marks what still needs us: the hand-check result (Threats to
  Validity) and the "three previously unreported BOLAs" claim (abstract and
  contribution 5).
- **Trimmed elsewhere** to stay at **10 pages**. No benchmark numbers changed.

## Merging editv2 (Nathan's expanded benchmark and CodeQL v2)

Branch `final-merged` combines `final-eval` (field study and specification study)
with `editv2` (expanded benchmark, CodeQL v2, report edits). What the merged report
does with each part of editv2:

- **Kept as written:** the 14 post-freeze pairs and refactored principals, CodeQL
  v2, the evaluation rerun, Table 4 (expanded benchmark) and its section, the v1/v2
  naming, American spelling, and the wording fixes in the field study and SDK
  paragraphs. The stability bars for the generic baselines (100, not 0) were right.
- **Condensed for length** (the report is now two-column, 7 pages with references): the v2 description and the list of v2's seven
  misses are now prose; Figure 1 was cut, since it repeated Table 2 (its confidence
  intervals moved into the table caption).
- **New figures:** Figure 1 diagrams the study; Figure 2 charts the 60 sampled alerts by
  label and how many the specification and v2 keep.
- **Notes resolved:** the "18 of 20 vs. 20 of 28" note was right that the wording
  was off. All 20 secure variants are flagged under `extract_helper`, 18 of them
  newly; G1 and REAL-003 were already false positives. The hand-check note is now
  the second-review sentence in Threats (below); no red text remains.
- **New: v2 on the field sample** (your future-work item 6). It clears 13 of 22 missed-guard false alarms but keeps 1 of 4 real bugs, losing one that v1 found: taint does not pass through the `==` inside an ORM `where(...)` clause, which likely also explains some of the cleared false alarms. On two repositories it used more than 9 GB of disk. See
  `experiments/spec_study/RESULTS.md`.
- **Second label review.** A separate agent, not shown the first labels, re-labeled
  the 14 checklist items from source. It confirmed all four real bugs and agreed on
  bug versus false alarm for all 14; it gave a different false-alarm cause for two
  (one guarded call it judged not an owned object, one single-user tutorial it judged
  not a server). The report says this, and says the authors did not re-label by hand.
- **Tests:** all 609 tests of the expanded benchmark pass on the merged branch.

## What we still need to do

1. **Optionally check the labels by hand (about 30–45 minutes).** Use the separate
   checklist, which is not in the repository. A hand check is stronger evidence than
   the second agent review; if you do it, replace the Threats sentence with your tally.
2. **Read Sections 7 and 8** and say whether anything is unclear.
3. **Responsible disclosure.** Before the paper or the results file goes public, we
   need to tell the owners of the three affected projects.

Full numbers: `experiments/wild_scan/RESULTS.md` and `experiments/spec_study/RESULTS.md`.
