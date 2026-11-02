# Spelling probes for the lab's Semgrep rules

These snippets are **not benchmark cases**. They have no tests and no labels in
`manifest.json`, and they are not runnable. Each one rewrites a benchmark handler
that the lab's rules (WRG-11/mcp-objauthz-lab @ 90781b2) missed or flagged, without
changing its authorization behavior, and asks whether the rules' verdict changes.
They support the RQ2 error analysis: is a miss caused by the authorization logic,
or only by how the code is spelled?

```sh
semgrep scan --metrics=off --no-git-ignore --config .lab/mcp-objauthz-lab/detection/semgrep/ experiments/spelling_probes
```

| Probe | Rewrite of | Behavior | Lab-rule verdict on the original | Verdict on the probe |
|---|---|---|---|---|
| `real001_method_style.py` | REAL-001 vulnerable | vulnerable | missed | **flagged** (`mcp-missing-object-authz-check`) |
| `real002_method_style.py` | REAL-002 vulnerable | vulnerable | missed | missed |
| `s09_ok_wrapper.py` | SYN-S9 vulnerable | vulnerable | missed | **flagged** (`mcp-missing-object-authz-check`) |
| `s03_direct_return.py` | SYN-S3 vulnerable | vulnerable | missed | missed |
| `s04_unwrapped.py` | SYN-S4 vulnerable | vulnerable | missed | missed |
| `s01_renamed_guard.py` | SYN-S1 **secure**, guard renamed to `ensure_same_tenant` | secure | not flagged | **flagged (false positive)** |

What this shows:

- **REAL-001 and SYN-S9 are missed only because of spelling.** Switching from a dict
  subscript (`SESSIONS[session_id]`) to a `get_*` method, and from a plain `return`
  to the lab's `return ok(...)`, makes the existing rule fire. The authorization
  logic is unchanged.
- **The rules recognize guards by name.** Renaming a correct guard to a name outside
  the rule's exemption list turns a secure handler into an alert.
- **Some misses survive the rewrites** (REAL-002 with an extra keyword argument on
  the mutation; S3 and S4 even in close-to-lab spellings). For these, the cause is
  narrower pattern matching, not only naming.
