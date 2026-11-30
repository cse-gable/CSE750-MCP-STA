#!/usr/bin/env bash
# Final evaluation: every configuration on the full corpus (20 pairs + 90 spelling
# variants), with SARIF written to results/eval/. Score with scripts/evaluate.py.
#
#   CODEQL_BIN=... SEMGREP_BIN=... bash scripts/run_evaluation.sh
#
# Semgrep scans only git-tracked files; commit generated variants first.
set -euo pipefail
project_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$project_dir"
codeql_bin="${CODEQL_BIN:-codeql}"
semgrep_bin="${SEMGREP_BIN:-semgrep}"
lab_dir="${LAB_DIR:-.lab/mcp-objauthz-lab}"
lab_commit=90781b21d432e80471c6b93d482a8a083a977a7a
query_pack_version=1.8.12
out=results/eval
mkdir -p "$out" .codeql
if [ ! -d "$lab_dir" ]; then
  git clone --quiet https://github.com/WRG-11/mcp-objauthz-lab.git "$lab_dir"
fi
git -C "$lab_dir" checkout --quiet "$lab_commit"
"$codeql_bin" version --format=json > "$out/codeql-version.json"
"$semgrep_bin" --version > "$out/semgrep-version.txt"

db=".codeql/eval-db-$(date +%s)"
"$codeql_bin" database create "$db" --language=python --source-root=benchmark > "$out/extraction.log" 2>&1
"$codeql_bin" pack download "codeql/python-queries@$query_pack_version" --dir=.codeql/packs > /dev/null
"$codeql_bin" database analyze "$db" \
  ".codeql/packs/codeql/python-queries/$query_pack_version/codeql-suites/python-security-extended.qls" \
  --search-path=.codeql/packs --format=sarif-latest --output="$out/codeql-stock.sarif" > "$out/codeql-stock.log" 2>&1
(cd rules/codeql && "$codeql_bin" pack install > /dev/null)
"$codeql_bin" database analyze "$db" rules/codeql/McpBolaUnboundSelector.ql \
  --format=sarif-latest --output="$out/codeql-refined.sarif" > "$out/codeql-refined.log" 2>&1

sg() { "$semgrep_bin" scan --disable-version-check "$@" benchmark; }
sg --metrics=off --config "$lab_dir/detection/semgrep/" --sarif -o "$out/semgrep-lab.sarif" > "$out/semgrep-lab.log" 2>&1
sg --metrics=off --config rules/semgrep/mcp-bola-refined.yml --sarif -o "$out/semgrep-refined.sarif" > "$out/semgrep-refined.log" 2>&1
sg --config=auto --sarif -o "$out/semgrep-auto.sarif" > "$out/semgrep-auto.log" 2>&1
printf 'SARIF written to %s/%s\n' "$project_dir" "$out"
