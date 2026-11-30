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

## What it means for the paper

The story changes from "our refined rules work" to:

> They work on the benchmark, but on real servers precision falls to about 7%. The
> reason is not the permission-check logic. It is that the tools don't know **who the
> user is**, or **whether there is more than one user**.

That gives us a measured answer to RQ2 ("why do the tools fail?") on real code. It
also removes the biggest weakness a grader would have pointed out: that we only
tested our own examples.

## What changed in the report

- New **Section 7: Field Study**, with one table.
- New sentences in the **abstract**, the **contributions** list and the
  **conclusion**.
- A new **threats to validity** paragraph. The sample was labelled with AI assistance,
  covers 60 alerts, and only the top-ranked repositories were scanned.
- **Future work** now names concrete fixes:
  - recognise real-world ways of getting the user
  - only flag servers that have more than one user
  - cover resource handlers, not just tools
- **Trimmed elsewhere** to stay at **10 pages**: related work, discussion, and
  smaller method details.

## What we still need to do

1. **Check the labels by hand (about 30–45 minutes).** The AI labelling needs a human
   spot-check before we submit. Use the separate checklist, which is not in the
   repository. When it's done, remove the **red sentence** in the Threats to
   Validity section, or change it if we disagree with any label.
2. **Read Section 7** and say whether anything is unclear.
3. **Responsible disclosure.** Before the paper or the results file goes public, we
   need to tell the owners of the three affected projects.

Full numbers: `experiments/wild_scan/RESULTS.md`. Scripts: `experiments/wild_scan/`.
