# CSE 750 — Milestone 2: Benchmark Progress and Next Steps

**Team NL-MCP-STA** — Nathan Gable, Lorenzo Price
**Project:** An Empirical Evaluation of Static Analysis for Object-Level Authorization (BOLA/IDOR) in MCP Servers
**Status date:** 2026-11-01

---

## 1. Where the benchmark stands

We have a working, tested **real-CVE arm** of the benchmark plus the full evaluation
harness (ground truth, scorer, and a recorded stock-tool baseline). The **synthetic
arm** that the proposal and the Milestone 2 design both call for is not built yet;
this document records what exists, how it compares to the plan, and exactly how we
will add the synthetic cases.

In one line: the plumbing and the real-world cases are done and green; the synthetic
cases and the custom detectors are the remaining work.

---

## 2. What has been done

### 2.1 Real-CVE case arm (5 paired cases, 10 variants)

Each case is a minimal Python/MCP reproduction of the *mechanism* of a published MCP
authorization advisory — not the upstream source. Every case ships a **vulnerable**
and a **secure** variant with its own in-memory state.

| ID | Scenario | CVE (product) | CWE |
|---|---|---|---|
| MCP-REAL-001 | Session reuse | CVE-2026-52869 (MCP Python SDK) | CWE-639 |
| MCP-REAL-002 | Task terminate | CVE-2026-52870 (MCP Python SDK) | CWE-639, 862 |
| MCP-REAL-003 | Credential reuse | CVE-2026-16496 (Terraform MCP Server) | CWE-639, 384 |
| MCP-REAL-004 | Scope filter bypass | CVE-2026-108586 (@1mcp/agent) | CWE-863 |
| MCP-REAL-005 | Enum scope | CVE-2026-55604 (deepseek-mcp-server) | CWE-639 |

The recurring shape is identical across all five: the vulnerable variant trusts a
caller-supplied identifier (session id, task id, credential handle, tag filter,
scope), while the secure variant binds the operation to the authenticated principal
before acting.

### 2.2 Harness and ground truth

- **Servers:** official MCP Python SDK, v1 FastMCP API, stdio-only. Each case exposes
  one tool, `execute`.
- **Ground truth:** `manifest.json` records per-case CVE/provenance, CWE, entrypoint,
  authorized/unauthorized arguments, expected results, and per-variant file +
  function locations and the `expected_bola` label.
- **Tests:** 24 `pytest` tests, all passing. For every variant they exercise a
  legitimate access and an unauthorized attempt, over both direct handler calls and
  real MCP initialization / tool discovery / tool calls over stdio. Secure variants
  must deny (PermissionError or MCP error); for state-mutating cases the store must be
  unchanged, i.e. denial precedes mutation.
- **Scorer:** `scripts/score_sarif.py` maps analyzer SARIF to the manifest, dedupes
  per variant, and reports TP/FN/FP/TN, precision and recall. The scoring unit is a
  **file** (the affected entrypoint's implementation), not a line or an alert.

### 2.3 Recorded stock-tool baseline

The unmodified CodeQL `python-security-extended` suite (CLI **2.27.1**,
`codeql/python-queries@1.8.12`) was run against the current corpus (18 Python files)
and produced **0 alerts**. Scored against ground truth: TP 0, FN 5, FP 0, TN 5 —
**recall 0.0, precision undefined**. The suite contains no rule for CWE-639/862/863,
so it flags none of the vulnerable variants and raises no false positive on the secure
ones. This is the intended motivation for the project: a generic suite does not catch
application-specific authorization flaws without MCP source models and an
ownership/scope-aware query. The result, versions, SARIF hash and per-file source
hashes are recorded in `reports/codeql-baseline.{json,md}`.

> Note recorded during this milestone: an earlier baseline SARIF described the
> *removed* synthetic corpus (`c01_owner_read`..`c08_resource_read`). It was retired
> and the baseline re-run against the real-CVE files, so the recorded numbers describe
> the current corpus.

---

## 3. Status against the proposal / Milestone 2 plan

| Planned item | Plan | Current state |
|---|---|---|
| Real-world cases | 3–6 documented BOLA/IDOR CVEs | **5 built** — within range |
| Synthetic cases | ~5 pattern categories (missing check, absent-enforcement write, helper/middleware guard, caller-scoped query, misleading checks) | **Not built yet** — see Section 4 |
| CodeQL baseline | Stock suite on the benchmark | **Done and recorded** (0 alerts) |
| Semgrep baseline | `semgrep scan --config=auto`, archive resolved rules | **Not started** |
| Custom CodeQL query | MCP-aware ownership/scope query | **Not started** (core deliverable) |
| Custom Semgrep rules | MCP-aware BOLA rules | **Not started** |
| Dev / held-out split | Grouped, paired variants kept together | **Pending** — needs synthetic cases for a meaningful split |

No specific *test count* was promised in either document; the quantified target is
cases (3–6 real-world, plus synthetic), and the per-case protocol is two checks
(permitted access + boundary attempt). We are on-plan for the real-world count and
owe the synthetic arm.

---

## 4. Plan for the synthetic arm (manual Node.js/TypeScript → Python conversion)

We will source the synthetic cases from **`WRG-11/mcp-objauthz-lab`** (MIT license),
a vulnerable-by-design MCP lab with **13 paired scenarios (S1–S13)**, each with a
`vuln` and `fixed` build, mapped to CWE-639/862/863 — the same weakness classes as our
real-CVE arm. Its scenarios cover and extend the proposal's five synthetic categories
(missing org-scope check, scope-as-param, list→get asymmetry, wildcard/sentinel
bypass, role/token bypass, foreign-parent injection, unscoped query, header/claim-as-
scope, batch-without-per-item-check).

**The lab is written in Node.js / TypeScript; our benchmark, CodeQL baseline and
scorer are all Python.** To keep a single language, a single harness and a single
scorer, we will **convert the scenarios to Python by hand** — reimplementing each
shape as a minimal FastMCP paired vulnerable/secure case in our existing
`benchmark/cases/` layout, exactly the way the real-CVE arm reproduces a mechanism
rather than copying source. The lab serves as the **design reference** (ground-truth
shapes, CWE mapping, expected detection), used under MIT with attribution; we do not
vendor its JavaScript.

This hand-conversion is intentionally left as the next piece of implementation work.
Each converted case will get: a `vulnerable.py` + `secure.py`, a manifest entry with
CWE and expected label, and the standard allow/deny pytest pair.

---

## 5. Open items — things not to forget

1. **Build the synthetic arm** (Section 4): convert a set of S1–S13 mapped to the
   proposal's five categories; keep each pair together for splitting.
2. **Author the MCP-aware CodeQL query** — source models for FastMCP tool inputs and
   `current_principal()`, ownership/session/scope guard recognition — and measure it
   against the recorded 0-alert baseline (the before/after story).
3. **Stand up the Semgrep arm** — stock `--config=auto` baseline (archive resolved
   rules) plus MCP-aware rules; the proposal compares CodeQL *and* Semgrep.
4. **Define the dev / held-out split** once synthetic cases exist; freeze rules before
   held-out evaluation; never split a vulnerable/secure pair across sets.
5. **Reproducibility discipline** — record CLI/pack versions and source hashes for
   every run, and re-run the baseline whenever the corpus changes (learned from the
   stale-SARIF issue this milestone).
6. **Report synthetic vs real-world separately**, as the proposal requires; note that
   the synthetic source was originally another language so the conversion is a labeled
   project contribution.

---

## 6. Getting started (for teammates)

Run the setup script from the repo root:

```sh
bash scripts/setup.sh
```

It creates the virtual environment, installs pinned dependencies, and runs the test
suite. Pass `--baseline` to also reproduce the stock CodeQL baseline (requires the
CodeQL CLI; see the script header). Full details are in `README.md`.
