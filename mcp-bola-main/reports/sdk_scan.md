# Upstream case study: MCP Python SDK v1.27.1 vs v1.27.2

Scanned with `experiments/sdk_scan/run.sh`. SARIF is in `reports/sarif/sdk/`. Counts
cover alerts in `src/` (about 20.5k lines of library code) and `examples/` (80 tool
functions).

| Configuration | v1.27.1 (vulnerable) | v1.27.2 (fixed) | Alerts in files the fix touched |
|---|---|---|---|
| CodeQL `security-extended` | 0 | 0 | 0 |
| Semgrep `--config=auto` | 3 (unrelated: 2 non-literal imports, 1 `shell=True`) | 3 (same) | 0 |
| Semgrep lab rules | 0 | 0 | 0 |
| Semgrep refined (ours) | 0 | 0 | 0 |
| CodeQL refined (ours) | 0 | 0 | 0 |

No configuration detects CVE-2026-52869 or CVE-2026-52870 in the real SDK code. Both
live in transport and task-management code. There the selector is a session id from
an HTTP header or a framework-resolved task id, and the principal is the transport
session. Neither is a tool parameter or `current_principal()`. Our reproductions
(REAL-001/002) move the selector into a tool argument and are detected by both
refined detectors, so the gap is in source and principal modeling. Only 2 of the 80
example tools take a selector-like parameter, and neither uses it to reach an
effect, so the absence of false positives is weak evidence of precision.
