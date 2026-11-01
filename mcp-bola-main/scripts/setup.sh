#!/usr/bin/env bash
#
# Teammate setup for the MCP BOLA/IDOR benchmark.
#
#   bash scripts/setup.sh              # venv + deps + run the test suite
#   bash scripts/setup.sh --baseline   # also reproduce the stock CodeQL baseline
#
# --baseline additionally requires the CodeQL CLI. By default it uses
# .codeql/tools/codeql/codeql if present; override with CODEQL_BIN=/path/to/codeql.
# It writes to a fresh database path so it never clobbers an existing one.
#
set -euo pipefail

project_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$project_dir"

run_baseline=0
for arg in "$@"; do
  case "$arg" in
    --baseline) run_baseline=1 ;;
    -h|--help) grep '^#' "$0" | grep -v '^#!' | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown argument: $arg" >&2; exit 2 ;;
  esac
done

# 1. Pick a Python interpreter (need 3.11+).
py=""
for cand in python3.13 python3.12 python3.11 python3; do
  if command -v "$cand" >/dev/null 2>&1; then
    if "$cand" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3,11) else 1)'; then
      py="$cand"; break
    fi
  fi
done
if [ -z "$py" ]; then
  echo "ERROR: Python 3.11+ not found. Install it and re-run." >&2
  exit 1
fi
echo "==> Using $("$py" --version) ($(command -v "$py"))"

# 2. Create the virtual environment (idempotent).
if [ ! -d .venv ]; then
  echo "==> Creating .venv"
  "$py" -m venv .venv
else
  echo "==> Reusing existing .venv"
fi

# 3. Install pinned dependencies.
echo "==> Installing dependencies from requirements.lock"
.venv/bin/python -m pip install --quiet --upgrade pip
.venv/bin/python -m pip install --quiet -r requirements.lock

# 4. Run the test suite.
echo "==> Running tests"
.venv/bin/python -m pytest -q

# 5. Optional: reproduce the stock CodeQL baseline.
if [ "$run_baseline" -eq 1 ]; then
  codeql_bin="${CODEQL_BIN:-$project_dir/.codeql/tools/codeql/codeql}"
  if [ ! -x "$codeql_bin" ] && ! command -v "$codeql_bin" >/dev/null 2>&1; then
    echo "WARNING: CodeQL CLI not found at '$codeql_bin'."
    echo "         Install it (https://github.com/github/codeql-cli-binaries/releases)"
    echo "         and set CODEQL_BIN, then re-run with --baseline. Skipping baseline."
  else
    echo "==> Reproducing CodeQL baseline (fresh database)"
    CODEQL_BIN="$codeql_bin" CODEQL_DATABASE=".codeql/baseline-$(date +%s)" \
      bash scripts/run_codeql_baseline.sh
    echo "==> Scoring baseline SARIF (stock suite has no BOLA rule; expect 0 alerts)"
    echo "    See reports/codeql-baseline.md for the recorded result."
  fi
fi

cat <<'EOF'

Done. Next steps:
  - Read docs/milestone2_progress.md for where the benchmark stands.
  - Run a single fixture:
      .venv/bin/python -m benchmark.cases.c01_session_reuse.vulnerable
    (waits for MCP JSON-RPC on stdin; connect with an MCP client)
  - manifest.json is the ground truth for cases, arguments and expected labels.
EOF
