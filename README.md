# How Well Does Static Analysis Find BOLA in MCP Servers?

Artifact for the CSE 750 final project report by Nathan Gable and Lorenzo Price
(Team NL-MCP-STA).

**Paper:** [`mcp-bola-main/docs/final_report/final_report.pdf`](mcp-bola-main/docs/final_report/final_report.pdf)

Broken object-level authorization (BOLA) is when a server acts on an object chosen by
the caller without checking that the caller may use it. In MCP, the AI agent chooses
tool arguments, including which object to open. This repository contains everything
behind the paper:

- **A benchmark** of 34 vulnerable/secure pairs of Python MCP tools. Every label comes
  from running the code, both by direct call and over a real MCP session. It also has
  117 behavior-preserving rewrites (renamed guards, extracted helpers, async tools,
  dictionaries instead of objects, wrapped results).
- **Our detectors:** refined Semgrep rules, a CodeQL query (v1) and a revised CodeQL
  query with built-in principal models (v2).
- **Results** for stock CodeQL, stock Semgrep, an existing MCP-aware rule set and our
  detectors, plus the code and aggregate results of the field study on 366
  open-source MCP servers.

## Headline results

| | Result | Where |
|---|---|---|
| Held-out bugs (9) | CodeQL v1 found 7, refined Semgrep 6, stock CodeQL and Semgrep 0 | [`reports/evaluation.md`](mcp-bola-main/reports/evaluation.md) |
| Rewrites (90) | CodeQL v1 kept its verdict on 85 | [`reports/evaluation.md`](mcp-bola-main/reports/evaluation.md) |
| Expanded benchmark (34 pairs) | CodeQL v2 found 27 with 1 false positive (development result) | [`reports/evaluation_rerun.md`](mcp-bola-main/reports/evaluation_rerun.md) |
| Field study (366 servers) | 6 real BOLAs in a sample of 60 alert groups | [`experiments/wild_scan/RESULTS.md`](mcp-bola-main/experiments/wild_scan/RESULTS.md) |
| Deployment specifications | Median alerts per repository fell from 192 to 29; all 6 real bugs kept | [`experiments/spec_study/RESULTS.md`](mcp-bola-main/experiments/spec_study/RESULTS.md) |

## Repository layout

Everything lives in [`mcp-bola-main/`](mcp-bola-main/):

| Path | Contents |
|---|---|
| `benchmark/cases/` | The 34 pairs: real-CVE reproductions (`c01`–`c05`), lab ports (`s01`–`s09`), guard patterns (`g01`–`g07`), layered cases (`r01`–`r05`), a new guard shape (`n01`) and field-derived cases (`w01`–`w08`) |
| `benchmark/variants/` | Generated behavior-preserving rewrites |
| `manifest.json`, `manifest_variants.json` | Labels, provenance and expected behavior for every case and rewrite |
| `split.json` | The frozen development / held-out split and the hashes of the rules frozen before the held-out run |
| `rules/` | Our detectors: `semgrep/mcp-bola-refined.yml`, `codeql/McpBolaUnboundSelector.ql` (v1), `codeql_v2/McpBolaV2.ql` (v2) |
| `scripts/` | Setup, baselines, full evaluation and scoring |
| `reports/` | Committed results and SARIF output |
| `tests/` | Behavioral tests for every case (609 tests) |
| `experiments/` | Field study (`wild_scan`), specification study (`spec_study`), blind hand-labeling tools (`hand_label`), SDK scan (`sdk_scan`) and probes of the lab rules (`spelling_probes`) |
| `docs/` | Final report source and PDF, milestone reports and the team's field-study brief |

## Quick start

Python 3.11 or newer:

```sh
cd mcp-bola-main
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.lock
.venv/bin/python -m pytest -q
```

The tests run every vulnerable and secure variant by direct call and over a real MCP
stdio session, and check that each one leaks or blocks as labeled (about 1.5 minutes).

To rerun all detectors on the benchmark and rewrites, then score them (needs the
CodeQL CLI and Semgrep):

```sh
CODEQL_BIN=/path/to/codeql SEMGREP_BIN=/path/to/semgrep bash scripts/run_evaluation.sh
.venv/bin/python scripts/evaluate.py results/eval evaluation_local
```

The benchmark's own documentation, including its trust model and case families, is in
[`mcp-bola-main/README.md`](mcp-bola-main/README.md).

## Responsible disclosure

The field study found real bugs in open-source MCP servers. We are reporting them
privately to their maintainers, so this repository does not name the projects with
real bugs, and the field-study results are anonymized. The per-repository sample,
labels and specifications stay outside the repository. We never ran code from scanned
repositories; the study only read it.

## License

MIT (see [`LICENSE`](LICENSE)). The lab-derived cases are ports of
[WRG-11/mcp-objauthz-lab](https://github.com/WRG-11/mcp-objauthz-lab) (MIT, commit
`90781b2`).
