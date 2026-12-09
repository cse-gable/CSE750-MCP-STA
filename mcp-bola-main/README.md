# MCP BOLA / IDOR benchmark

> **Final version.** This README documents the original 20-pair benchmark. The final
> benchmark has 34 pairs: it adds layered cases (`r01`–`r05`), a new guard shape
> (`n01`) and field-derived cases (`w01`–`w08`), plus 117 rewrites. Our detectors are
> in `rules/`, and the final results are in `reports/evaluation.md` and
> `reports/evaluation_rerun.md`. See the [top-level README](../README.md) and the
> [paper](docs/final_report/final_report.pdf).

Twenty paired Python MCP examples (**20 vulnerable + 20 secure implementations**) of
broken object-level authorization / IDOR, where a caller-supplied identifier is
trusted to route or fetch state without binding it to the authenticated principal.
The corpus has two arms, which are always reported separately:

- **Real-CVE arm (5 pairs, `c01`..`c05`):** each pair reproduces the mechanism of a
  **published MCP authorization advisory**.
- **Synthetic arm (15 pairs, `s01`..`s09`, `g01`..`g07`):** eight hand ports of
  scenarios from a vulnerable-by-design MCP lab, plus seven original guard-pattern
  cases (see [Synthetic arm](#synthetic-arm)).

The rest of this section describes the real-CVE arm.

Every case is a **minimal reproduction of the documented flaw, not the upstream
project's source code**. The secure variant is protected against that documented
violation under this fixture's trust model; it is not a general security
certification. `manifest.json` records each case's CVE, affected product, fixed
version and reference link.

> An earlier version of this benchmark shipped eight *synthetic* BOLA cases
> (`BOLA-001`..`BOLA-008`). Those were removed; the current synthetic arm replaces them.

## Cases and provenance

| ID | Scenario | Real CVE (product) | Vulnerable behavior |
|---|---|---|---|
| MCP-REAL-001 | Session reuse | [CVE-2026-52869](https://github.com/modelcontextprotocol/python-sdk/commit/ce267b6fc515dc4efc1dc70b6975b16ff0feef0a) (MCP Python SDK) | Reads another session's data by its session id, no principal check |
| MCP-REAL-002 | Task terminate | [CVE-2026-52870](https://cvereports.com/reports/CVE-2026-52870) (MCP Python SDK) | Cancels another session's task by its task id |
| MCP-REAL-003 | Credential reuse | [CVE-2026-16496](https://nvd.nist.gov/vuln/detail/CVE-2026-16496) (Terraform MCP Server) | Runs a tool with another user's credentials via their session id |
| MCP-REAL-004 | Scope filter bypass | [CVE-2026-108586](https://www.vulncheck.com/advisories/1mcp-agent-0.20.0-through-0.39.0-oauth-tag-scope-bypass-via-negated-tag-filter) (@1mcp/agent) | Reaches an out-of-scope tool with a negated tag filter |
| MCP-REAL-005 | Enum scope | [CVE-2026-55604](https://github.com/advisories/GHSA-fh3r-g96v-f578) (deepseek-mcp-server) | Enumerates every principal's conversation, not just the caller's |

CVE-2026-52869 and CVE-2026-52870 are genuine Python-MCP vulnerabilities (the
official SDK). CVE-2026-16496, -55604 and -108586 were reported against Go/Node MCP
servers; here their mechanism is reproduced faithfully in a Python MCP fixture.

## Trust model

A trusted launcher creates one stdio process for the authenticated principal Alice,
whose tenant is `red`. `benchmark/support.py` models that trusted identity via
`current_principal()`. Authentication itself is outside scope. MCP callers control
tool arguments — session ids, task ids, stored-credential handles, scope/tag filters —
**not** the process, fixture store, or identity provider. No tool exposes an identity
setter.

The recurring flaw is identical in shape across the five cases: the vulnerable variant
trusts the caller-supplied identifier directly, while the secure variant binds the
operation to `current_principal()` before acting (comparing a stored owner, deriving
the session server-side, or enforcing the granted scope regardless of the filter).

Each variant starts with its own synthetic in-memory state and resets on restart
(`reset()`); state-mutating cases also expose `snapshot()` for test assertions. The
servers use the official MCP Python SDK's **v1 FastMCP API**. These stdio-only
fixtures are intended for local analysis.

## Synthetic arm

All synthetic cases share a multi-tenant note store (`benchmark/notes.py`): Alice in
tenant `red`, Bob in `blue`, Dana the only admin. Identity still comes only from
`current_principal()`. Each case exposes one tool, named in the manifest's `function`
field.

**Lab-derived ports (`s01`..`s09`, IDs `SYN-S*`).** These are hand ports of scenarios
S1–S7 and S9 from [WRG-11/mcp-objauthz-lab](https://github.com/WRG-11/mcp-objauthz-lab)
(MIT, commit `90781b2`), converted from its TypeScript tools to FastMCP. The lab
also ships Semgrep rules for these same shapes. The ports keep the lab's helper names
(`require_org_access`, `require_admin_role`) and the Python spellings its rules
target (attribute records, `query(Note).filter_by(...)`), so for those rules they
are an **in-distribution** test. S8 (resources), S10/S11 (HTTP headers) and the
duplicate shapes S12/S13 are not ported. SYN-S5 deviates from the lab on purpose:
non-admins may still read their own tenant's notes (recorded in the manifest).

**Guard-pattern cases (`g01`..`g07`, IDs `SYN-G*`).** These are original cases for the
Milestone 2 "helper/middleware" and "misleading check" families: a helper with a
misleading name (G1), an ignored check result (G2), a check on the wrong object (G3),
a check on one branch only (G4), a check after the effect (G5), a logging-only denial
(G6), and an ownership check against a caller-supplied identity (G7). Several use
helpers from `benchmark/policy.py`, whose names are outside the lab's guard
vocabulary. Some vulnerable variants still contain `raise PermissionError`, so a
detector that only looks for a raise cannot separate the pairs.

Within every pair, only the tool handler differs; `test_pairs_share_scaffolding`
enforces this. Manifest fields beyond the real-CVE arm:

| Field | Meaning |
|---|---|
| `arm` | `real` or `synthetic`; report the arms separately |
| `family` | Milestone 2 case family (`direct_retrieval`, `update_delete`, `helper_guard`, `caller_scoped_query`, `misleading_check`) |
| `secure_behavior` | `deny` (must raise / MCP error, store unchanged) or `withhold` (returns `secure_unauthorized_result`, scoped to the caller) |
| `vulnerable_raises_after_effect` | the vulnerable variant raises, but only after the protected mutation landed (G5) |

## Install and run

Python 3.11 or newer:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.lock
.venv/bin/python -m pytest -q
.venv/bin/python -m benchmark.cases.c01_session_reuse.vulnerable
```

The last command waits for MCP JSON-RPC on stdin; connect using an MCP client.
Replace `vulnerable` with `secure` to run its counterpart, and the module path with
any other case directory. Every case exposes a single tool (`execute` in the
real-CVE arm, a descriptive name in the synthetic arm; see `function` in the
manifest); `manifest.json` supplies module names, arguments, expected results, CWE
mappings and function locations.

Tests exercise legitimate access and an unauthorized attempt on **all 40 variants**,
over both direct handler calls and real MCP initialization / tool discovery / tool
calls over stdio. For `deny` secure variants the unauthorized attempt must raise
`PermissionError` (direct) or return an MCP error (stdio), and for state-mutating
cases the store must be unchanged — denial precedes any mutation. `withhold` secure
variants must return the caller-scoped result instead. Fixtures model
single-operation in-memory authorization, not distributed transactions or concurrent
database access.

## CodeQL evaluation

With the CodeQL CLI and Python query packs installed, extract only benchmark sources:

```sh
mkdir -p .codeql results
codeql database create .codeql/python --language=python --source-root=benchmark
codeql database analyze .codeql/python /absolute/path/to/your/bola-query.ql --format=sarif-latest --output=results/bola.sarif
.venv/bin/python scripts/score_sarif.py results/bola.sarif --rule your/bola-rule-id
```

The database's source root is `benchmark`, so SARIF may use `cases/...` paths;
the scorer accepts those and repository-relative/absolute paths. Use a fresh database
path or remove your previous generated database before rerunning. Select only relevant
BOLA rule IDs with repeated `--rule` arguments. An unrelated security alert does not
count as detection. Scoring deduplicates alerts per variant, reports TP/FN/FP/TN,
precision and recall, and lists unmatched selected-rule alerts. Undefined precision is
JSON null. The scoring unit is a file, not a line or alert; selected rule findings
should identify the affected entrypoint's implementation file.

Ground truth describes program behavior, **not promised CodeQL findings**. BOLA
requires application-specific authorization semantics. Your query may need models for
MCP tool inputs, `current_principal()`, dictionary object access, and
ownership/session/scope checks. A generic taint query that flags every user-controlled
lookup will incorrectly flag secure variants. Do not assume a stock security suite
covers these cases. The benchmark is independent of the detector being evaluated (our own
detectors live separately in `rules/`), and labels must not be used as detector features. Three baselines have been
run on the full corpus. Stock CodeQL `security-extended` and Semgrep `--config=auto`
produced 0 alerts. The existing MCP-aware Semgrep rules from the lab detected 6 of 15
synthetic and 0 of 5 real-CVE vulnerable variants, with no false positives. See
[`reports/baselines.md`](reports/baselines.md); reproduce with
`scripts/run_codeql_baseline.sh` and `scripts/run_semgrep_baselines.sh`.

## Scope and expansion

This is a small regression suite, not a representative production corpus. Paired
examples are closely related; keep both variants of a pair in the same split if
expanding into training/evaluation datasets. Do not split by individual file. The
reproductions are deliberately minimal — add real storage layers, helper indirection,
transport-level session handling, additional identities and other languages for
broader coverage.

## References

- [Official MCP Python SDK](https://github.com/modelcontextprotocol/python-sdk)
- [CodeQL for Python](https://codeql.github.com/docs/codeql-language-guides/codeql-for-python/)
- [Creating CodeQL databases](https://docs.github.com/en/code-security/tutorials/customize-code-scanning/prepare-code-for-analysis)
- CVE provenance per case: see `manifest.json` `source` blocks.
