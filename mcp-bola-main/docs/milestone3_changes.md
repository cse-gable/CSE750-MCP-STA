# Milestone 3 — What changed since Milestone 2

**Team NL-MCP-STA** — Nathan Gable, Lorenzo Price
**Branch:** `synthetic-arm` · **Date:** 2026-11-02

This document explains every change made on top of the Milestone 2 state
(`docs/milestone2_progress.md`, commit `6ca263a`). It is meant to be read before
reviewing the PR. The short version:

- The **synthetic arm** is built: 15 new vulnerable/secure pairs, so the corpus has
  grown from 5 to 20 pairs (40 programs). This is the Node.js/TypeScript → Python
  conversion that `milestone2_progress.md` §4 listed as the next task.
- **All three baselines** (stock CodeQL, Semgrep `--config=auto`, the existing
  MCP-aware Semgrep rules) have been run on the full corpus, which gives our first
  real RQ1/RQ2 results.
- **Nothing in the real-CVE arm changed.** `c01`..`c05` and `benchmark/support.py`
  are byte-for-byte the same, as their recorded hashes confirm.

---

## 1. New benchmark cases

### 1.1 Lab ports — `SYN-S1`..`SYN-S9` (8 pairs)

Hand ports of scenarios from
[WRG-11/mcp-objauthz-lab](https://github.com/WRG-11/mcp-objauthz-lab) (MIT, pinned
to commit `90781b2`), the source chosen in Milestone 2. Each TypeScript tool was
reimplemented as a FastMCP tool. No JavaScript is vendored.

| ID | Dir | Bug in the vulnerable variant | Secure variant |
|---|---|---|---|
| SYN-S1 | `s01_note_delete` | Deletes any tenant's note by id | `require_org_access` before delete |
| SYN-S2 | `s02_note_search` | Caller's `org_id` overrides the session tenant | Ignores `org_id` (withholds) |
| SYN-S3 | `s03_note_batch_get` | Batch get with no per-item tenant filter | Filters to caller's tenant (withholds) |
| SYN-S4 | `s04_note_export` | `"*"`/`"all"` exports every tenant | Wildcard requires admin role |
| SYN-S5 | `s05_note_admin_get` | Admin-named tool, no role check | Cross-tenant read requires admin |
| SYN-S6 | `s06_note_create_in_org` | Writes into the caller-chosen org | Always writes to own org (withholds) |
| SYN-S7 | `s07_note_get_by_query` | `filter_by(id=...)` omits the tenant key | `filter_by(id=..., org_id=...)` |
| SYN-S9 | `s09_note_share_redeem` | Trusts the note id inside a client-held grant | Re-checks the note against the session |

**Not ported, on purpose:** S8 (MCP *resources*, not tools — the harness is
tool-based), S10/S11 (only reachable over HTTP headers; our fixtures are stdio), and
S12/S13 (same code shape as S3/S2).

**Ported to stay close to the lab's rules.** The ports keep the lab's guard names
(`require_org_access`, `require_admin_role`), attribute-style records (`note.id`),
and SQLAlchemy-style queries, because those are the spellings the lab's Python
Semgrep rules look for. This makes the lab ports a fair **in-distribution** test for
those rules.

**One deliberate deviation (SYN-S5), please review.** The lab's fixed build denies
every non-admin. That would leave our "permitted access" test with nothing to
exercise, so in our secure variant a non-admin can still read notes in their own
tenant, and only cross-tenant reads require admin. This is recorded in the manifest
(`source.deviation`).

### 1.2 Guard-pattern cases — `SYN-G1`..`SYN-G7` (7 pairs, original)

Milestone 2 §2.1 called for "helper/middleware" and "misleading check" cases. None
existed, so these are new. In most of them the vulnerable variant **does contain a
check, just a broken one.** Several vulnerable variants even `raise
PermissionError`, so no detector can separate a pair just by looking for a guard.

| ID | Dir | What's wrong with the check |
|---|---|---|
| SYN-G1 | `g01_misleading_helper` | Helper `get_authorized_note` checks nothing (the secure variant uses `get_owned_note`, which does) |
| SYN-G2 | `g02_ignored_check` | `can_access(...)` is called but its result is thrown away |
| SYN-G3 | `g03_wrong_object` | Checks the destination note, not the source it reads from |
| SYN-G4 | `g04_one_branch_check` | Checks only on the `summary` branch, not on `full` |
| SYN-G5 | `g05_check_after_effect` | Deletes first, checks second (raises, but too late) |
| SYN-G6 | `g06_logging_only_denial` | Logs the violation, then returns the data anyway |
| SYN-G7 | `g07_caller_supplied_identity` | Compares the owner to a caller-supplied `user_id` |

The helpers in `benchmark/policy.py` deliberately use names outside the lab's guard
vocabulary, which tests whether detectors rely on names.

### 1.3 Shared code for the synthetic arm

| File | Purpose |
|---|---|
| `benchmark/notes.py` | Multi-tenant note store (Alice in `red`, Bob in `blue`, Dana is admin), ported from the lab's `store.js`/`auth.js` |
| `benchmark/policy.py` | Guard helpers for the G cases, two of them with intentionally misleading names |

Identity still comes **only** from `benchmark/support.py: current_principal()`. No
tool can set identity.

---

## 2. Harness changes (`tests/`, `manifest.json`)

Porting the lab exposed three assumptions in the original tests that don't hold for
real fixes. The test protocol was generalized, not weakened:

| Before | After | Why |
|---|---|---|
| Every tool is named `execute` | Tool name comes from the manifest's `function` field | Real tool names matter to detectors (e.g. "admin" in S5) |
| A secure variant must **deny** (raise / MCP error) | `secure_behavior`: `deny` (store must be unchanged), or `withhold` (must return only the caller's data, `secure_unauthorized_result`) | Lab fixes for S2/S3/S6 ignore the caller's scope instead of erroring |
| A vulnerable variant must **return** the leaked data | `vulnerable_raises_after_effect: true` lets it raise, but then the mutation **must** have landed | G5 is vulnerable precisely because it raises after deleting |

New manifest fields: `arm` (`real`/`synthetic`, reported separately), `family`
(the Milestone 2 case family), and the two fields above. Real-CVE entries gained only
`arm: "real"`.

New test `test_pairs_share_scaffolding`: within a pair, everything outside the tool
handler must be identical, so a label can only come from the authorization logic.

**Test count: 24 → 85, all passing**: 20 cases × 2 variants × (direct + MCP stdio),
plus the manifest, scaffolding and scoring tests.

Case files were generated from a single spec so each pair shares identical
scaffolding. The generator was a one-off and is not committed; edit the case files
directly.

---

## 3. Scoring and baseline tooling (`scripts/`)

| File | Change |
|---|---|
| `scripts/score_sarif.py` | `--arm real\|synthetic` scores one arm; `--all-rules` scores every rule a SARIF declares (only for BOLA-only rule sets like the lab's). Alerts on the other arm's files are ignored, not reported as unmatched. |
| `scripts/run_semgrep_baselines.sh` | **New.** Runs `--config=auto` and the lab rules (cloned into `.lab/`, pinned to `90781b2`) and writes SARIF to `results/`. |
| `scripts/run_codeql_baseline.sh` | Unchanged; rerun on the new corpus. |

Two practical gotchas, now in the script comments: Semgrep only scans **git-tracked**
files (stage new cases before scanning), and `--config=auto` refuses to run with
metrics off.

---

## 4. Results (`reports/`)

All three baselines were rerun on the full 40-variant corpus. See
`reports/baselines.md`; every number, tool version and hash is in
`reports/baselines.json`, and the SARIFs are archived in `reports/sarif/` (local
paths scrubbed).

| Configuration | Real-CVE (5 bugs) | Synthetic (15 bugs) | False alarms |
|---|---|---|---|
| CodeQL 2.27.1 `security-extended` | 0 | 0 | 0 |
| Semgrep 1.183.0 `--config=auto` (1,074 rules) | 0 | 0 | 0 |
| Semgrep + lab's MCP-aware rules | 0 | **6** | 0 |

Broken down for the lab rules: **5/8** on ports of their own scenarios, **1/7** on
the guard-pattern cases, **0/5** on real-CVE cases.

`experiments/spelling_probes/` holds six rewrites that keep the behavior but change
the spelling. They show the misses are often about syntax. REAL-001 is caught once
`SESSIONS[id]` becomes `SESSIONS.get_session(id)`, and a correct guard renamed to
`ensure_same_tenant` triggers a false positive. These probes are evidence for RQ2,
not benchmark cases.

`reports/codeql-baseline.md` now has a note saying it is superseded for the current
corpus; it stays as the record of the original 5-case run.

---

## 5. Decisions that need Nathan's review

1. **Labels on the 15 new pairs.** The tests prove the behavior, but please sanity
   check that each pair tests what its row above says.
2. **SYN-S5 deviation** (§1.1).
3. **Proposed dev / held-out split** (grouped by pair, frozen before writing rules):
   - *Development:* S1–S7, S9, G1, G3, G5
   - *Held-out:* G2, G4, G6, G7, REAL-001..005, and an upstream `python-sdk`
     v1.27.1 / v1.27.2 snapshot (still to be scanned)
4. **Reporting rule:** lab ports are never counted as held-out data for the lab's
   own rules (in-distribution).

## 6. Reproduce

```sh
bash scripts/setup.sh                                   # venv + 85 tests
bash scripts/run_semgrep_baselines.sh                   # semgrep on PATH (needs setuptools<81)
CODEQL_DATABASE=.codeql/baseline-$(date +%s) bash scripts/run_codeql_baseline.sh
.venv/bin/python scripts/score_sarif.py results/semgrep-lab.sarif --all-rules --arm synthetic
```

Versions used: Python 3.12, `mcp==1.30.0`, `pytest==9.1.1`, Semgrep 1.183.0, CodeQL
CLI 2.27.1 with `codeql/python-queries@1.8.12`.
