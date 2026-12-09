---
title: "Field study: what happened when we ran our rules on real MCP servers"
subtitle: "Brief for the team (CSE 750, NL-MCP-STA)"
geometry: margin=0.85in
fontsize: 11pt
---

> **Note.** This is the team's internal working brief from the field study, kept for the record.
> Some numbers here were later revised; the paper has the final figures.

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
   rubric to decide whether it is a real bug. A second set of agents labeled all 60
   again without seeing the first labels, a third agent settled the 14
   disagreements, and we (the authors) then labeled all 60
   by hand without seeing the agents' labels. Our labels matched the final labels on every one.
4. **Tested known real bugs.** We took two real, already-fixed authorization bugs in
   Python MCP servers and checked whether our detectors flag the version before the
   fix.

## What we found

| Question | Answer |
|---|---|
| How many alerts? | About **69,000**, a median of 87 per repository. That is more alerts than tools. |
| How many are real bugs? | **6 of 60 sampled.** Weighted by how big each group of alerts is, about **9%** overall (95% CI 3.8–21.2%) and **6.7%** for our CodeQL query (1.4–27.1%). |
| Is it better when CodeQL and Semgrep agree? | **No.** Alerts both flag score 1 real bug out of 15; each tool alone scores 1 or 2. |
| Do we catch known real bugs? | **0 of 2.** We miss the Langflow CVE (CVE-2026-105699) completely, and our alerts on the other one don't change after the fix. |

### Why so many false alarms (54 of 60)

- **18: the check was there, but we didn't see it.** Real servers get the current
  user from a login token or a "claims" object. Our detectors only recognise
  `current_principal()`, the name used in our test cases. When they can't see who
  the user is, they can't recognise a permission check either, so they flag
  everything.
- **27: there is no "other user".** Many MCP servers run on one person's laptop with
  that person's own credentials. This kind of bug needs two users, so it can't exist
  there.
- **6: not really an object ID,** or not an MCP tool at all (including tools that
  are no longer mounted).
- **3: an outside service checks permissions itself,** for example a GitHub or AWS
  API called with the user's own token.

### The real bugs

We found five real authorization bugs in MCP tools in four projects, and a sixth in
an ordinary web API route:

- a multi-tenant SaaS (two tools that take the tenant or user ID from the caller)
- a server whose SSO middleware never checks the requested workspace
- an unauthenticated server that trusts a caller-supplied organisation ID
- a game backend whose tool takes the acting user's ID as an argument

**We do not name these projects anywhere public until their owners have been told.**

## Follow-up: telling the detectors the facts they assume

Our detectors silently assume three things the benchmark always gives them: who the
user is (`current_principal()`), that there is more than one user, and that requests
come in through `@mcp.tool`. We let AI agents write those facts down for each of the
51 sampled repositories, **without showing them our alerts or labels**, and re-ran
the detectors.

| | Before | With the facts |
|---|---|---|
| Real bugs kept | 6 of 6 | **6 of 6** |
| Precision on the 60 alerts (unweighted) | 10.0% | **17.1%** |
| Median alerts per repository (these 51) | 192 | **29** |
| False alarms on single-user servers | 27 | **3** |
| "The check was there" false alarms | 18 | 17 |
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
  the label-review sentence in Threats (see Label review below); no red text remains.
- **New: v2 on the field sample** (your future-work item 6). It clears 12 of 17 missed-guard false alarms and keeps 2 of 6 real bugs, the same number as v1 but not the same two; it loses one that v1 found: taint does not pass through the `==` inside an ORM `where(...)` clause, which likely also explains some of the cleared false alarms. On two repositories it used more than 9 GB of disk. See
  `experiments/spec_study/RESULTS.md`.
- **Label review.** A second set of agents re-labeled all 60 without seeing the
  first labels. They agreed on bug versus false alarm for 57 of 60 and on the cause
  for 46. An adjudicating agent settled the 14 disagreements: two alerts became real
  bugs (a second tool in the multi-tenant SaaS and the game backend), and eleven
  false alarms changed cause, mostly to single-user. The authors then labeled all 60
  by hand, blind to the agents' labels, and the human labels matched the final labels on every group. The report and both RESULTS files use these
  final labels.
- **Tests:** all 609 tests of the expanded benchmark pass on the merged branch.

## What we still need to do

1. **Read Sections 7 and 8** and say whether anything is unclear.
2. **Responsible disclosure.** Before the paper or the results file goes public, we
   need to tell the owners of the five affected projects (four with MCP tool bugs,
   one with the REST route).

Full numbers: `experiments/wild_scan/RESULTS.md` and `experiments/spec_study/RESULTS.md`.

## Review fixes (before submission)

An independent reviewer pass flagged four problems; the report now:

- reports field precision weighted by stratum size and per detector (about 9% overall, 6.7% for
  CodeQL v1), and states the sampling frame (repositories regex-classed as multi-user);
- compares CodeQL v2 with v1 (both find 2 of 6 real bugs), says the v2 sample is conditional on
  the frozen detectors, and gives total alerts next to medians;
- marks v2's expanded-benchmark results as development results, and says which pairs have rewrites;
- says the label agreement is between agent passes and that the authors' check was not blind,
  and adds that the specification study's gain is post hoc and partly built in.

It also renames the "Real-CVE" stratum to "CVE-derived", states the specification's change to
non-tool sources, answers each research question explicitly, adds an ethics and disclosure
paragraph, fixes the artifact claim (public after disclosure) and the missing Langflow reference.
