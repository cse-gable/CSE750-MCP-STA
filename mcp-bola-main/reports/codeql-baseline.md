# CodeQL baseline — stock suite on the real-CVE corpus

> **Superseded for the current corpus by [`baselines.md`](baselines.md)** (2026-11-02,
> 20 cases / 40 variants, CodeQL plus both Semgrep baselines). The same CLI and pack
> again produced 0 alerts. This file remains the record of the 5-case run.

**Status: recorded. The unmodified `python-security-extended` suite produced 0 alerts.**

Run on 2026-11-01 against the current real-CVE corpus
(`MCP-REAL-001`..`MCP-REAL-005`, 10 variants; corpus commit `f6550e5`), the
unmodified Python `security-extended` suite produced **0 alerts** across all 18
scanned Python files (the 10 case variants plus package `__init__` and `support`
modules).

| Item | Value |
|---|---|
| CodeQL CLI | 2.27.1 (`938af36`) |
| Query pack | `codeql/python-queries@1.8.12` |
| Suite | `python-security-extended.qls` |
| Source root | `benchmark` |
| Python files scanned | 18 |
| Total alerts | 0 |
| SARIF | `results/codeql-baseline.sarif` (sha256 `049fa85d…`) |

Scored against the corpus ground truth (scoring unit = file, 5 vulnerable + 5
secure entrypoints): TP 0, FN 5, FP 0, TN 5 — **recall 0.0, precision undefined**
(no positive predictions). The stock suite detects none of the five vulnerable
variants and raises no false positive on the five secure ones, because it simply
emits nothing here: it contains no rule tagged CWE-639, CWE-862 or CWE-863, the
weaknesses these cases exercise.

This is the expected result and the intended motivation for the benchmark: a
generic security suite does not flag application-specific authorization flaws
without MCP source models and an ownership/scope-aware query. **This record is a
provenance baseline for the stock suite only; no custom BOLA-aware detector has
been run against this corpus yet.**

> A prior baseline had been recorded against the earlier *synthetic* corpus
> (eight paired `BOLA-00x` cases, 16 variants), which has since been removed. That
> SARIF scanned case directories (`c01_owner_read`..`c08_resource_read`) that no
> longer exist; its numbers and source hashes have been retired and do not
> describe these files. The stale artifacts have been regenerated against the
> current corpus.

## Reproduction

The source root is `benchmark`, so the command and scorer are unchanged:

```sh
CODEQL_DATABASE=.codeql/baseline-repeat bash scripts/run_codeql_baseline.sh
```

Use a fresh database path each time (CodeQL refuses an existing database); the
script pins the query pack, and the CLI can be supplied with `CODEQL_BIN`. The run
writes `results/codeql-baseline.sarif`, `results/analysis.log`,
`results/extraction.log` and `results/codeql-version.json`. Score the SARIF with
`scripts/score_sarif.py` against your selected rule IDs, and record the CLI and
query-pack versions alongside any numbers you report. Source-file sha256 hashes for
this run are listed in `reports/codeql-baseline.json`.

References: [official CLI releases](https://github.com/github/codeql-cli-binaries/releases),
[CodeQL Python documentation](https://codeql.github.com/docs/codeql-language-guides/codeql-for-python/).
