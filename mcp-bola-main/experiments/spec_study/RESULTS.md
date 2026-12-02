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

| Label (original count) | principal facts only | deployment gate only | full spec |
|---|---|---|---|
| TP (4) | 4 | 4 | 4 |
| FP-guarded (23) | 22 | 23 | 22 |
| FP-single-principal (19) | 19 | 1 | 1 |
| FP-not-object (10) | 10 | 5 | 5 |
| FP-upstream-authz (4) | 4 | 3 | 3 |
| **Kept / precision** | 59 / 6.8% | 36 / 11.1% | **35 / 11.4% [4.5, 26.0]** |

For comparison, filtering on the labellers' own judgement of intended multi-user use
gave 4/33 = 12.1%. The blind specifications classify 21 of the 51 repositories as
single-principal, although all 51 were regex-classified as multi-principal
candidates.

Of the 23 guarded false positives, 9 come from the lab rules only. Of the 14 that our
refined detectors raise, the principal facts remove 1 (a guard keyed to a
`ContextVar` principal). From the label reasons, the remaining guards are mostly
owner-scoped ORM or SQL queries (`select(...).where(X.owner_id == user.id)`, SQL
with `AND api_key_hash = %s`) and resolver helpers that return an already-checked
object, plus two in code that is no longer mounted. Our guard model has no barrier
for either form, even when the principal is known.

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

1. The deployment fact is the largest single lever. It nearly doubles precision and
   cuts alert volume by 85% (median) without losing a true positive.
2. Principal facts are needed for recall on real fixes, but they do not remove
   guarded false positives. Those need guard models for scoped queries and resolver
   helpers.
3. This reuses the 60 labelled alerts, and the specification fields were chosen after
   seeing their causes. It supports the explanation; a fresh sample is needed for an
   unbiased precision estimate.
