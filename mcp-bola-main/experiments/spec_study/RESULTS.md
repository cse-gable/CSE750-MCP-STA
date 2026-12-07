# Specification study: results (run of 2026-12-02)

51 repositories (all repositories in the 60-alert field sample), rescanned at the
commits the field study used, with CodeQL 2.27.1 and Semgrep 1.183.0. Specifications
were written blind by LLM agents (see README.md). Projects are not named here.

## Sanity check

With an empty specification, `McpBolaSpec.ql` and the generated Semgrep rules give
results identical to the frozen detectors on the whole benchmark (116 CodeQL and 138
Semgrep results, same file and line).

## The 60 labelled alerts

An alert group is kept if a detector that flagged it originally still flags that
handler (`principal` column), if its repository is specified as multi-principal
(`gate`), or both (`full`). The lab rules take no specification, so only the gate
can remove their alerts.

Labels are the final, author-reviewed field labels (see `../wild_scan/RESULTS.md`).

| Label (count) | principal facts only | deployment gate only | full spec |
|---|---|---|---|
| TP (6) | 6 | 6 | 6 |
| FP-guarded (18) | 17 | 18 | 17 |
| FP-single-principal (27) | 27 | 3 | 3 |
| FP-not-object (6) | 6 | 6 | 6 |
| FP-upstream-authz (3) | 3 | 3 | 3 |
| **Kept / sample precision (unweighted)** | 59 / 10.2% [4.7, 20.5] | 36 / 16.7% [7.9, 31.9] | **35 / 17.1% [8.1, 32.7]** |

For comparison, filtering on the labellers' own judgement of intended multi-user use
gave 6/33 = 18.2% [8.6, 34.4]. The blind specifications classify 21 of the 51 repositories as
single-principal, although all 51 were regex-classified as multi-principal
candidates.

Of the 18 guarded false positives, 8 come from the lab rules only. Of the 10 that our
refined detectors raise, the principal facts remove 1 (a guard keyed to a
`ContextVar` principal). From the label reasons, the remaining guards are mostly
owner-scoped ORM or SQL queries (`select(...).where(X.owner_id == user.id)`, SQL
with `AND api_key_hash = %s`) and resolver helpers that return an already-checked
object. Our guard model has no barrier
for either form, even when the principal is known.

**Labels.** A second, blind pass by other agents re-labeled all 60 groups from source.
It agreed with the first labels on TP versus FP for 57 of 60 (kappa 0.70) and on the
cause for 46 (kappa 0.68). An adjudicating agent settled the 14 disagreements from
both arguments and the code; this added two true positives and moved eleven false
positives between causes, mostly to single-principal. The authors then labeled all 60
by hand, blind to the agents' labels; their labels matched the final labels on every group (bug vs. FP and cause). The numbers above use these final labels.

## Alert volume (refined CodeQL + Semgrep, 51 repositories)

| | frozen | with spec (no gate) | with spec + gate |
|---|---|---|---|
| Alerts | 22,533 | 23,375 | 9,590 |
| Median per repository | 192 | — | 29 |
| Handler-level groups | 8,325 | 8,314 | — |

The specifications add 172 alert groups (new entry points and principal forms);
these are not labelled.

## Recall on the two real fixes

A fix counts as detected when the vulnerable version is flagged at the fixed
handler and the fixed version is not.

| Case | frozen | entry points only | full spec |
|---|---|---|---|
| Langflow CVE-2026-105699 (`read_resource` handler) | CodeQL 0/0, Semgrep 0/0 | CodeQL flags both | **CodeQL flags vulnerable only**; Semgrep flags both |
| memory-hub cascading delete | CodeQL flags both, Semgrep flags both | CodeQL flags both | **CodeQL flags vulnerable only**; Semgrep flags both |

The entry-points-only ablation shows that the principal facts are what separate the
fixed versions: once the analysis knows the principal, it recognises the check the
fix adds. CodeQL recall on these two fixes goes from 0/2 to 2/2. The specifications for
these two cases were written from the vulnerable files only.

## Takeaways

1. The deployment fact is the largest single lever. On the sample it removes 24 of 27
   single-principal false positives without losing a true positive, and cuts total
   alert volume by 57% (median by 85%). The sample-rate change (10.0% to 17.1%) is post
   hoc and its intervals overlap, so it explains the false positives rather than
   measuring a gain.
2. Principal facts are needed for recall on real fixes, but they do not remove
   guarded false positives. Those need guard models for scoped queries and resolver
   helpers.
3. This reuses the 60 labelled alerts, and the specification fields were chosen after
   seeing their causes. It supports the explanation; a fresh sample is needed for an
   unbiased precision estimate.

## CodeQL v2 on the same sample (run of 2026-12-04)

`rules/codeql_v2/McpBolaV2.ql`, unchanged and without a specification, run by
`run_v2_field.py` on the same repositories and commits and scored by `score_v2.py`.
On two repositories, one of them a 1.8 MB checkout, v2's query evaluation used more
than 9 GB of disk and was stopped, so 58 of the 60 labeled groups are scored. Both
unscored groups are false positives (one guarded, one upstream authorization).

| Label (scored) | v2 | v2 + deployment gate |
|---|---|---|
| TP (6) | 2 | 2 |
| FP-guarded (17) | 5 | 5 |
| FP-single-principal (27) | 13 | 1 |
| FP-not-object (6) | 2 | 2 |
| FP-upstream-authz (2) | 2 | 2 |
| **Kept / precision** | 24 / 8.3% [2.3, 25.8] | 12 / 16.7% [4.7, 44.8] |

- v2 reports only 5 of the 17 scored guarded groups, against 17 of 18 with the
  specification (see the ORM caveat below).
- It keeps 2 of the 6 true positives, both in the multi-tenant SaaS; v1 also flags 2
  of 6, but only one of these. On the same 17 scanned guarded groups, v2 reports 5 and
  v1 8. Neither CodeQL query flags the REST route or the game tool, which only
  the lab rules found, and v1 also missed the SSO case. v2 no longer flags the
  unauthenticated server's tool that trusts a caller-supplied organization id, which
  v1 found. Cause: the caller's ids reach only the `==` comparisons inside an ORM
  `select(...).where(...)` clause, and v2 propagates no taint through a comparison,
  so the query result and the returned dict are never tainted. A flow trace on that
  tool shows taint stopping at the comparison operands.
- The same blind spot plausibly accounts for part of the cleared guarded groups,
  which are mostly owner-scoped ORM queries: v2 stops reporting them without
  checking that the scope binds the principal.
- Volume, on the 47 repositories with valid v1 records: median 46 v2 alerts per
  repository against 74 for v1, but 8,870 in total against 7,781. v2 also raises 186
  alert groups that no frozen detector raised.
- Real fixes: v2 raises no alert on either version of either case. The Langflow
  handler's selector is named `uri`, which the selector-name heuristic does not
  match, and the memory server's cascade is not reported.

Neither approach is enough on this sample. v2 clears false positives that the
specification cannot, partly by not following taint into ORM queries. The
specification keeps the recall and supplies the deployment fact.
