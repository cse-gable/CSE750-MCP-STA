#!/usr/bin/env bash
set -euo pipefail
project_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$project_dir"
codeql_bin="${CODEQL_BIN:-$project_dir/.codeql/tools/codeql/codeql}"
query_pack_version=1.8.12
mkdir -p .codeql results
"$codeql_bin" version --format=json > results/codeql-version.json
"$codeql_bin" pack download "codeql/python-queries@$query_pack_version" \
  --dir=.codeql/packs --common-caches=.codeql/cache
# CodeQL refuses an existing database; retain old runs or use another path.
database_path="${CODEQL_DATABASE:-.codeql/baseline-db}"
"$codeql_bin" database create "$database_path" --language=python \
  --source-root=benchmark --threads=2 --common-caches=.codeql/cache \
  > results/extraction.log 2>&1
"$codeql_bin" database analyze "$database_path" \
  ".codeql/packs/codeql/python-queries/$query_pack_version/codeql-suites/python-security-extended.qls" \
  --format=sarif-latest --output=results/codeql-baseline.sarif \
  --threads=2 --ram=4096 --common-caches=.codeql/cache --search-path=.codeql/packs \
  > results/analysis.log 2>&1
printf 'Baseline SARIF: %s/results/codeql-baseline.sarif\n' "$project_dir"
