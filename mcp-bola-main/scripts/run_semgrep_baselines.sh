#!/usr/bin/env bash
# Semgrep baselines: the registry's --config=auto and the existing MCP-aware
# rules shipped by WRG-11/mcp-objauthz-lab, pinned to one commit.
#
#   bash scripts/run_semgrep_baselines.sh
#
# Override the binary with SEMGREP_BIN and the lab checkout with LAB_DIR.
# Semgrep scans only git-tracked files, so commit or `git add` new cases first.
set -euo pipefail
project_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$project_dir"
semgrep_bin="${SEMGREP_BIN:-semgrep}"
lab_dir="${LAB_DIR:-.lab/mcp-objauthz-lab}"
lab_commit=90781b21d432e80471c6b93d482a8a083a977a7a
mkdir -p results
if [ ! -d "$lab_dir" ]; then
  git clone --quiet https://github.com/WRG-11/mcp-objauthz-lab.git "$lab_dir"
fi
git -C "$lab_dir" checkout --quiet "$lab_commit"
"$semgrep_bin" --version > results/semgrep-version.txt
"$semgrep_bin" scan --metrics=off --disable-version-check \
  --config "$lab_dir/detection/semgrep/" \
  --sarif -o results/semgrep-lab.sarif benchmark > results/semgrep-lab.log 2>&1
# --config=auto resolves registry rules at scan time and refuses to run with
# metrics off. The SARIF's tool.driver.rules records the rules it resolved.
"$semgrep_bin" scan --config=auto --disable-version-check \
  --sarif -o results/semgrep-auto.sarif benchmark > results/semgrep-auto.log 2>&1
printf 'Semgrep SARIF: %s/results/semgrep-{lab,auto}.sarif\n' "$project_dir"
