#!/usr/bin/env bash
# Reproduce the baseline scans recorded in docs/deploy-readiness.md.
#
# Read-only. Scans the upstream template and this repository. Deploys nothing,
# needs no AWS credentials.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
UPSTREAM="${1:-$REPO_ROOT/legacy-app/upstream}"
TEMPLATE="$UPSTREAM/MonoToMicroAssets/MonoToMicroCF.yaml"

if [ ! -f "$TEMPLATE" ]; then
  echo "error: $TEMPLATE not found. Run legacy-app/fetch.sh first." >&2
  exit 1
fi

missing=0
for t in cfn-lint checkov detect-secrets; do
  command -v "$t" >/dev/null || { echo "missing: $t" >&2; missing=1; }
done
[ "$missing" -eq 0 ] || { echo "install the tools above and re-run" >&2; exit 1; }

echo "=============================================================="
echo " cfn-lint : upstream CloudFormation"
echo "=============================================================="
cfn-lint "$TEMPLATE"; echo "  exit=$?"

echo
echo "=============================================================="
echo " checkov : upstream CloudFormation"
echo "=============================================================="
checkov -f "$TEMPLATE" --framework cloudformation --compact --quiet; echo "  exit=$?"

echo
echo "=============================================================="
echo " detect-secrets : THIS repository (invariant I4)"
echo "=============================================================="
# Scans our own tree, not upstream - upstream's hardcoded credentials are a
# documented finding (see docs/findings-baseline.md F-02), not a leak of ours.
cd "$REPO_ROOT" || exit 1
if [ -f .secrets.baseline ]; then
  git ls-files -z | xargs -0 detect-secrets-hook --baseline .secrets.baseline; echo "  exit=$?"
else
  echo "no .secrets.baseline yet; generating one for review"
  detect-secrets scan --all-files > .secrets.baseline
  echo "  wrote .secrets.baseline - audit it with: detect-secrets audit .secrets.baseline"
fi

echo
echo "=============================================================="
echo " reminders"
echo "=============================================================="
cat <<'MSG'
  - Do NOT deploy without patching B-2 (security group open to 0.0.0.0/0 on
    port 80). It violates invariant I1 in docs/threat-model.md.
  - To check THIS repository rather than the upstream, run scripts/check.sh.
MSG
