# Real-world field study: results (run of 2026-11-30)

Produced by `overnight.py` (9 h, 2 workers) and `summarize.py`. Repositories with possible
undisclosed vulnerabilities are anonymised here; the identities stay outside the repository
until responsible disclosure is done.

## Corpus

| | count |
|---|---|
| Python MCP repositories found by GitHub code search | 7,012 |
| Cloned and censused (within 9 h, ordered by relevance) | 637 |
| With at least one tool taking a selector-like parameter | 537 |
| Fully analysed (Semgrep lab + refined, CodeQL refined) | 366 (47.3 M LOC) |
| Tool functions / tools with a selector-like parameter | 105,940 / 63,905 |
| Architecture: multi-principal candidate / local datastore / delegating or stateless | 307 / 67 / 263 |
| Analysis failures (CodeQL / Semgrep) | 3 / 1 |

## Alert volume

| Tool | alerts | repos with ≥1 alert |
|---|---|---|
| CodeQL refined | 29,935 | 356 |
| Semgrep refined | 34,020 | 357 |
| Semgrep lab | 4,898 | 194 |

The median analysed repository received 87.5 alerts. In multi-principal candidates there were 55,149
alerts over 42,078 tool functions, more than one alert per tool. CodeQL and Semgrep (refined) agreed
on 13,691 of 24,289 handler-level alert groups.

## Precision: stratified random sample

60 handler-level alert groups were drawn from multi-principal-candidate repositories: 15 per
agreement stratum, seed 750, at most one per repository per stratum (51 repositories). Each was
labelled against source read at the scanned commit by LLM agents following a written rubric
(authors' spot-check pending). Repository code was never executed.

| Stratum | TP | precision [95% Wilson] |
|---|---|---|
| CodeQL + Semgrep refined agree | 1/15 | 6.7% [1.2, 29.8] |
| Semgrep refined only | 1/15 | 6.7% [1.2, 29.8] |
| CodeQL refined only | 1/15 | 6.7% [1.2, 29.8] |
| Lab rules only | 1/15 | 6.7% [1.2, 29.8] |
| **All** | **4/60** | **6.7% [2.6, 15.9]** |
| Only servers intended to be multi-user (33) | 4/33 | 12.1% [4.8, 27.3] |

The lab-only true positive is a REST route, not an MCP tool, so the MCP-scoped rate is 3/60.

False-positive causes (56):

| Cause | n | What it means |
|---|---|---|
| FP-guarded | 23 | A check exists the rules did not see. It usually sits in a helper (an owner- or tenant-scoped query inside a called function, `authorize(...)`, or token-subject comparison). Sometimes the role gate is coarse, or the code is unreachable. |
| FP-single-principal | 19 | Local, stdio or operator-credential servers have no second principal, so there is nothing to bypass. |
| FP-not-object | 10 | The parameter is not an object reference (an echo in a test, public catalogue data, a SHA inside an already-chosen repo), or the alert is not in an MCP tool at all. |
| FP-upstream-authz | 4 | The selector is forwarded to an upstream API that authorises it with the caller's own credentials. |

Agreement between the two refined tools does not raise precision: agreeing alerts score 1/15, the
same as each tool alone. On the benchmark the tools were complementary; in the field they mostly
share false positives.

### True positives (anonymised; to be disclosed before publication)

- **A. Multi-tenant SaaS, HTTP MCP endpoint.** A tool takes a caller-chosen `env_id`, loads the
  environment by id alone, and writes with that environment's stored credentials. There is no
  tenant check. Both refined tools flag it.
- **B. Knowledge-base server with SSO middleware.** A tool takes `workspace_id`/`user_id` from the
  arguments and reads that workspace's stored connector data. The middleware checks only that some
  valid token is present. Flagged by Semgrep refined only.
- **C. Construction-estimation backend.** An unauthenticated MCP server (published port) filters by a
  caller-supplied `org_id`, so it leaks other organisations' data. Flagged by CodeQL refined only.
- **D. (Out of MCP scope) FastAPI route.** `PUT`/`DELETE /reviews/{id}` has no ownership check.
  Flagged by the lab rules.

## Recall on known real-world MCP BOLAs

The run also found 28 MCP authorization advisories. Two real fixes in Python MCP code were tested
before and after the fix:

| Case | Shape | Semgrep refined | Semgrep lab | CodeQL refined |
|---|---|---|---|---|
| CVE-2026-105699 (Langflow ≤1.9.0): `resources/read` reads another user's flow file | low-level `@server.read_resource()`; principal from a `ContextVar` | 0 / 0 | 0 / 0 | 0 / 0 |
| memory-hub #710: `delete_memory` cascade crosses tenants | FastMCP tool; the root object was checked, its descendants were not | 2 / 2 | 0 / 0 | 1 / 1 |

Cells read alerts before / after the fix. Neither case is detected in a useful way. Langflow is
missed outright: its source is a resource handler, not `@*.tool`, and its principal is not a
recognised accessor. memory-hub's alerts are identical before and after the fix, so they do not
point at the bug, which is a transitive (cascading) object access.

Fix-commit mining produced 705 candidates, a noisy regex match on commit messages. Only 8 add a
principal comparison plus a deny inside an MCP handler; memory-hub is the clearest.

## Interpretation

1. Benchmark precision does not carry over. On the benchmark, refined CodeQL had 0 FP on held-out
   cases; in the field its precision is about 7%. The gap is explained by two things the benchmark
   does not model: guards inside helper code (23/56) and servers that have no second principal
   (19/56).
2. A deployment precondition is the largest single fix. Restricting to servers meant to be
   multi-user doubles precision, from 6.7% to 12.1%. Detecting that a server serves more than one
   principal belongs in the analysis, not in the triage.
3. Real BOLAs exist and the tools find some. 3 MCP-tool BOLAs turned up in 60 sampled alerts, each
   flagged by a different tool combination.
4. Known real-world BOLAs fall outside the source and principal model. Resource handlers, the
   low-level server API, ContextVar principals and cascading effects are not covered, so recall on
   real fixes is 0/2.

## Follow-up

`../spec_study/RESULTS.md` re-runs the refined detectors on the 51 sampled
repositories with a blind, per-repository specification (principal accessors,
multi-principal or not, entry points). It keeps all four true positives, raises
precision to 11.4%, cuts the median alerts per repository from 192 to 29, and lets
the CodeQL query separate both real vulnerable/fixed pairs above. It does not
remove the guarded false positives, which need models for owner-scoped queries and
resolver helpers.
