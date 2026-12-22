#!/usr/bin/env bash
# Deploy the sandbox application stack. Enforces invariants I2 and I5.
#
# Runs infra/guard.sh first and stops if it refuses, then deploys
# infra/legacy-stack.yaml with the stack-level tags that infra/ttl-check.sh
# reads. Deploying the template by hand with `aws cloudformation deploy` skips
# both: the account guard does not run, and the stack carries no TTLHours tag,
# so the TTL check cannot see it. That is the gap this script closes.
#
# Usage:
#   ACKNOWLEDGE_VULNERABLE_APP=I-UNDERSTAND-THIS-DEPLOYS-VULNERABLE-CODE \
#   ALERT_EMAIL=you@example.com bash infra/deploy.sh [stack-name]
#
# Optional: TTL_HOURS (default 8), NETWORK_EXPOSURE (private | edge-allowlist,
# default private), PRESENTER_CIDR (required for edge-allowlist),
# BUDGET_LIMIT_USD (default 200).
set -euo pipefail

STACK="${1:-c2c-sandbox}"
TTL_HOURS="${TTL_HOURS:-8}"
NETWORK_EXPOSURE="${NETWORK_EXPOSURE:-private}"
BUDGET_LIMIT_USD="${BUDGET_LIMIT_USD:-200}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

: "${ALERT_EMAIL:?set ALERT_EMAIL to the address that owns the budget, alarm and database alerts for this stack}"
case "$TTL_HOURS" in ''|*[!0-9]*) echo "TTL_HOURS must be a whole number" >&2; exit 2 ;; esac

echo "== guard =="
bash "$HERE/guard.sh"

REGION="${AWS_REGION:-$(aws configure get region)}"

params=(
  AcknowledgeVulnerableApp="${ACKNOWLEDGE_VULNERABLE_APP:-}"
  AlertEmail="$ALERT_EMAIL"
  TtlHours="$TTL_HOURS"
  BudgetLimitUsd="$BUDGET_LIMIT_USD"
  NetworkExposure="$NETWORK_EXPOSURE"
)
if [ "$NETWORK_EXPOSURE" = "edge-allowlist" ]; then
  : "${PRESENTER_CIDR:?edge-allowlist needs PRESENTER_CIDR, a single address such as 198.51.100.7/32}"
  params+=(PresenterCidr="$PRESENTER_CIDR")
fi

echo
echo "== deploying $STACK in $REGION (exposure: $NETWORK_EXPOSURE, TTL ${TTL_HOURS}h) =="
# Stack-level tags. CloudFormation propagates them to the resources that support
# tags, and infra/ttl-check.sh finds project stacks by the Project tag.
aws cloudformation deploy \
  --template-file "$HERE/legacy-stack.yaml" \
  --stack-name "$STACK" \
  --region "$REGION" \
  --capabilities CAPABILITY_IAM \
  --no-fail-on-empty-changeset \
  --tags \
    Project=code-to-cloud-secure-modernization \
    TTLHours="$TTL_HOURS" \
    ContainsVulnerableCode=true \
  --parameter-overrides "${params[@]}"

echo
aws cloudformation describe-stacks --stack-name "$STACK" --region "$REGION" \
  --query 'Stacks[0].Outputs[].{Key:OutputKey,Value:OutputValue}' --output table
echo
echo "Check its lifetime with: bash infra/ttl-check.sh"
echo "Tear it down with:      bash infra/teardown.sh $STACK"
