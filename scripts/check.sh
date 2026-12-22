#!/usr/bin/env bash
# Run every check this repository relies on, against this repository.
#
# Read-only. Deploys nothing and needs no AWS credentials. Exits non-zero if
# any check fails. scan-baseline.sh is different: it scans the UPSTREAM
# application's template, to reproduce docs/deploy-readiness.md.
#
# Required: cfn-lint, checkov, shellcheck, pre-commit, python3 with PyYAML.
# Optional (skipped with a note if absent): actionlint, zizmor.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT" || exit 1

failed=0
run() {
  local name="$1"; shift
  printf '\n== %s\n' "$name"
  if "$@"; then printf '   pass\n'; else printf '   FAIL\n'; failed=1; fi
}

missing=0
for t in cfn-lint checkov shellcheck pre-commit; do
  command -v "$t" >/dev/null || { echo "missing: $t" >&2; missing=1; }
done
[ "$missing" -eq 0 ] || { echo "install the tools above and re-run" >&2; exit 2; }

templates=()
while IFS= read -r f; do templates+=("$f"); done < <(git ls-files 'infra/*.yaml')
scripts=()
while IFS= read -r f; do scripts+=("$f"); done < <(git ls-files '*.sh')

checkov_args=()
for t in "${templates[@]}"; do checkov_args+=(-f "$t"); done

run "cfn-lint (${#templates[@]} templates)" cfn-lint "${templates[@]}"
run "checkov (CloudFormation)" checkov --quiet --compact --framework cloudformation "${checkov_args[@]}"
run "shellcheck (${#scripts[@]} scripts)" shellcheck --severity=warning "${scripts[@]}"
run "pre-commit (all hooks, all files)" pre-commit run --all-files

if python3 -c "import yaml" 2>/dev/null; then
  run "control tests (tests/test_controls.py)" python3 -m unittest discover -s tests
  run "mutation check (each control test fails when its control is removed)" python3 tests/mutations.py
else
  printf '\n== control tests\n   FAIL: python3 has no PyYAML (pip install PyYAML==6.0.2)\n'; failed=1
fi

workflow=infra/github-actions/workflows/cloud-modernization.yml
if command -v actionlint >/dev/null; then
  run "actionlint" actionlint "$workflow"
else
  printf '\n== actionlint\n   skipped: not installed\n'
fi
if command -v zizmor >/dev/null; then
  run "zizmor (auditor persona)" zizmor --offline --persona=auditor "$workflow"
else
  printf '\n== zizmor\n   skipped: not installed (try: uvx zizmor@1.32.0)\n'
fi

printf '\n'
if [ "$failed" -eq 0 ]; then echo "All checks passed."; else echo "One or more checks FAILED."; fi
exit "$failed"
