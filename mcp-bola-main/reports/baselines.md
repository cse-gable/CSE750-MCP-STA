# Baselines: stock CodeQL, Semgrep `--config=auto`, and the existing MCP-aware rules

**Run 2026-11-02 on the full corpus: 20 paired cases, 40 variants (5 real-CVE + 15
synthetic).** Scoring unit = variant file; numbers come from `scripts/score_sarif.py`.
Every number, version, SARIF hash and source hash is in [`baselines.json`](baselines.json),
and the SARIF files are in [`sarif/`](sarif/). In the archived SARIFs, local absolute
paths are replaced with `$PROJECT`/`$WORKDIR`, and the lab rule IDs carry the prefix
`mcp-objauthz-lab.detection.semgrep.`. The recorded hashes are of these archived files.

| Tool / configuration | Arm | TP | FP | FN | TN | Precision | Recall |
|---|---|---:|---:|---:|---:|---|---|
| CodeQL 2.27.1, `python-security-extended` (pack 1.8.12) | real | 0 | 0 | 5 | 5 | undefined | 0.00 |
| | synthetic | 0 | 0 | 15 | 15 | undefined | 0.00 |
| Semgrep 1.183.0, `--config=auto` (1074 rules resolved, 290 run) | real | 0 | 0 | 5 | 5 | undefined | 0.00 |
| | synthetic | 0 | 0 | 15 | 15 | undefined | 0.00 |
| Semgrep 1.183.0, MCP-aware lab rules (WRG-11/mcp-objauthz-lab @ 90781b2) | real | 0 | 0 | 5 | 5 | undefined | 0.00 |
| | synthetic | **6** | 0 | 9 | 15 | 1.00 | **0.40** |

Neither generic configuration raised a single alert of any kind on the 65 scanned
files, so their zeros describe coverage, not security. The resolved `auto` rule IDs
are archived in [`semgrep-auto-resolved-rules.txt`](semgrep-auto-resolved-rules.txt).

## Where the MCP-aware rules hit and miss

The synthetic arm has two halves. Eight cases are Python ports of the lab's own
scenarios (S1–S7, S9), written in the spellings the lab's Python rules target. Seven
guard-pattern cases (G1–G7) are original to this benchmark.

| Stratum | Detected | Which |
|---|---|---|
| Lab-derived ports (in-distribution) | **5 / 8** | S1, S2, S5, S6, S7 (missed S3, S4, S9) |
| Guard-pattern cases (out-of-distribution) | **1 / 7** | G5 (missed G1, G2, G3, G4, G6, G7) |
| Real-CVE reproductions | **0 / 5** | none |

No secure variant was flagged. Per-miss notes for the RQ2 error analysis:

| Case | Why the existing rules miss it (first pass) |
|---|---|
| REAL-001..005 | Objects are dict subscripts (`SESSIONS[session_id]`), not `store.get_*()` calls; no rule models that access shape. The spelling probe shows REAL-001 is caught once rewritten with a `get_*` method and `return ok(...)`. |
| S3 | The Python batch rule did not match the comprehension as written. A closer-to-fixture rewrite also misses (spelling probe). |
| S4 | The wildcard rule did not match the `org_id == "*" or org_id == "all"` guard returning a wrapped list. It still misses when unwrapped (spelling probe). |
| S9 | The read branch of the missing-check rule requires `return ok(obj)`. The probe with that wrapper is caught. |
| G1 | The missing check is hidden in a cross-module helper whose name implies authorization. |
| G2 | The policy helper is called and its result discarded; no rule reasons about unused results. |
| G3 | A guard exists, but on the wrong object (destination checked, source not). |
| G4 | The guard covers only one branch. |
| G6 | The denial is logging only. |
| G7 | The ownership comparison uses a caller-supplied `user_id`. |
| G5 (hit) | The guard comes after the delete; the rule's "guard between fetch and mutation" constraint correctly fires. |

In the other direction, the spelling probes show that the rules recognize guards by
**name**. A correct guard renamed to `ensure_same_tenant` is reported as a missing
check (a false positive). See [`../experiments/spelling_probes/`](../experiments/spelling_probes/README.md).

## Reproduction

```sh
CODEQL_DATABASE=.codeql/baseline-$(date +%s) bash scripts/run_codeql_baseline.sh
bash scripts/run_semgrep_baselines.sh          # needs semgrep on PATH or SEMGREP_BIN
.venv/bin/python scripts/score_sarif.py results/semgrep-lab.sarif --all-rules --arm synthetic
```

`--all-rules` is appropriate for the lab rule set, where every rule targets BOLA. For
`auto` and stock CodeQL, select BOLA rule IDs explicitly with `--rule` (both produced
zero alerts here, so the choice does not change these numbers).
