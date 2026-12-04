# Specification study

**Question.** The field study (`../wild_scan/RESULTS.md`) attributes nearly every false
positive to a fact the detectors were never given, not to wrong guard reasoning. If
that is right, telling the detectors those facts should remove false positives
without touching the guard logic. This experiment tests that.

**Specification.** Per repository, five facts; three are machine-usable here:

| Fact | Spec field | Used by |
|---|---|---|
| Who the principal is | `principal.calls`, `context_vars`, `attributes`, `params` | CodeQL and Semgrep guard recognition |
| Whether there is a second principal | `multi_principal` | deployment gate (all alerts) |
| Where requests enter | `entry_decorators` | extra sources and return sinks |
| What an owned object is / who enforces access | not encoded | — |

**Who wrote the specs.** LLM agents (one per batch of about nine repositories) given
only the repository source and `SPEC_PROMPT.md`. They had no access to the alerts,
the sample or the labels. The two real-fix cases were specified from the vulnerable
version's files only. Specs were used exactly as written, with invalid identifiers
dropped by `make_spec.py`. The per-repository specs and records name the sampled
projects, several with possibly unpatched bugs, so they stay outside the repository
until disclosure is done.

**Detectors.** `codeql/McpBolaSpec.ql` is a copy of the frozen query whose built-in
assumptions (`@*.tool(...)` entry points, `current_principal()`) moved into
`SpecFacts.qll`. `make_spec.py` writes a per-repository `SpecFacts.qll` and a Semgrep
rule file in which every guard pattern that mentions `current_principal()` is
duplicated per spec principal form. With an empty spec both produce exactly the
frozen detectors' results on the original 20-pair benchmark as of commit `c948a3b`,
before the post-freeze refactor (116 CodeQL and 138 Semgrep results, identical by
file and line). The frozen rules in `rules/` are unchanged.

**Run.** `run_spec_study.py` rescans each repository at the commit the field study
scanned. `score.py` checks, for each of the 60 labelled alert groups, whether a
detector that flagged it originally still flags that handler, then applies the
deployment gate. Repository code is never executed.

**Caveats.** The study reuses the 60 labelled alerts, and the spec fields were chosen
after seeing their false-positive causes, so it supports the explanation; it is not
an unbiased precision estimate. A fresh sample is needed for that.

**CodeQL v2 on the same sample.** `run_v2_field.py` runs the revised query
(`rules/codeql_v2`, no specification) on the same repositories and commits, and
`score_v2.py` scores it against the same 60 labeled alert groups, with and without
the deployment gate taken from the specifications.

Results: see `RESULTS.md`.
