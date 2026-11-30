#!/usr/bin/env bash
# Upstream case study: scan the MCP Python SDK before (v1.27.1) and after (v1.27.2)
# the fixes for CVE-2026-52869 and CVE-2026-52870 with every configuration.
#
#   SDK_REPO=/path/to/python-sdk CODEQL_BIN=... SEMGREP_BIN=... LAB_DIR=... \
#     bash experiments/sdk_scan/run.sh
#
# SDK_REPO must be a clone of github.com/modelcontextprotocol/python-sdk. The
# script adds worktrees for both tags and writes SARIF to results/sdk/.
set -euo pipefail
project_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$project_dir"
codeql_bin="${CODEQL_BIN:-codeql}"
semgrep_bin="${SEMGREP_BIN:-semgrep}"
lab_dir="${LAB_DIR:-.lab/mcp-objauthz-lab}"
query_pack_version=1.8.12
out=results/sdk
mkdir -p "$out" .codeql
"$codeql_bin" pack download "codeql/python-queries@$query_pack_version" --dir=.codeql/packs > /dev/null
(cd rules/codeql && "$codeql_bin" pack install > /dev/null)
for tag in v1.27.1 v1.27.2; do
  src="$project_dir/.codeql/sdk-$tag"
  [ -d "$src" ] || git -C "$SDK_REPO" worktree add --quiet "$src" "$tag"
  db=".codeql/sdk-db-$tag-$(date +%s)"
  # Whole checkout; summaries keep only alerts in src/ (library) and examples/
  # (the bundled example servers, the only code that defines tools).
  "$codeql_bin" database create "$db" --language=python --source-root="$src" \
    > "$out/$tag-extraction.log" 2>&1
  "$codeql_bin" database analyze "$db" \
    ".codeql/packs/codeql/python-queries/$query_pack_version/codeql-suites/python-security-extended.qls" \
    --search-path=.codeql/packs --format=sarif-latest --output="$out/$tag-codeql-stock.sarif" > /dev/null 2>&1
  "$codeql_bin" database analyze "$db" rules/codeql/McpBolaUnboundSelector.ql \
    --format=sarif-latest --output="$out/$tag-codeql-refined.sarif" > /dev/null 2>&1
  for cfg in lab refined auto; do
    case "$cfg" in
      lab) args=(--metrics=off --config "$lab_dir/detection/semgrep/") ;;
      refined) args=(--metrics=off --config "$project_dir/rules/semgrep/mcp-bola-refined.yml") ;;
      auto) args=(--config=auto) ;;
    esac
    (cd "$src" && "$semgrep_bin" scan --disable-version-check "${args[@]}" --sarif \
      -o "$project_dir/$out/$tag-semgrep-$cfg.sarif" src examples > /dev/null 2>&1)
  done
done
printf 'SDK SARIF written to %s/%s\n' "$project_dir" "$out"
