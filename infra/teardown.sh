#!/usr/bin/env bash
# Tear down the demo stack. Enforces invariant I5 and mitigates threat T-10.
#
# Deletes ONLY the stack this repository created. The target account holds
# unrelated work, so nothing here touches anything outside the named stack.
set -euo pipefail

STACK="${1:-c2c-sandbox}"
REGION="${AWS_REGION:-$(aws configure get region)}"
ACCOUNT="$(aws sts get-caller-identity --query Account --output text)"

echo "Account: $ACCOUNT"
echo "Region : $REGION"
echo "Stack  : $STACK"
echo

if ! aws cloudformation describe-stacks --stack-name "$STACK" --region "$REGION" >/dev/null 2>&1; then
  echo "Stack '$STACK' not found. Nothing to do."
  exit 0
fi

# Show exactly what will go, so this is never a blind delete.
echo "Resources that will be deleted:"
aws cloudformation list-stack-resources --stack-name "$STACK" --region "$REGION" \
  --query 'StackResourceSummaries[].[ResourceType,LogicalResourceId]' --output text | sed 's/^/  /'
echo

printf 'Delete stack %s in %s? Type the stack name to confirm: ' "$STACK" "$ACCOUNT"
read -r reply
[ "$reply" = "$STACK" ] || { echo "Aborted."; exit 1; }

# S3 buckets will not delete while they hold objects. Empty only the buckets
# this stack owns, resolved from the stack itself rather than by name guessing.
for logical in LogBucket ContextBucket; do
  bucket="$(aws cloudformation describe-stack-resource --stack-name "$STACK" --region "$REGION" \
            --logical-resource-id "$logical" \
            --query 'StackResourceDetail.PhysicalResourceId' --output text 2>/dev/null || true)"
  if [ -n "$bucket" ] && [ "$bucket" != "None" ]; then
    echo "Emptying s3://$bucket"
    aws s3 rm "s3://$bucket" --recursive --only-show-errors || true
    # Versioning is on, so delete markers and old versions must go too.
    aws s3api delete-objects --bucket "$bucket" --region "$REGION" \
      --delete "$(aws s3api list-object-versions --bucket "$bucket" --region "$REGION" \
        --query '{Objects: Versions[].{Key:Key,VersionId:VersionId}}' --output json 2>/dev/null)" \
      >/dev/null 2>&1 || true
    aws s3api delete-objects --bucket "$bucket" --region "$REGION" \
      --delete "$(aws s3api list-object-versions --bucket "$bucket" --region "$REGION" \
        --query '{Objects: DeleteMarkers[].{Key:Key,VersionId:VersionId}}' --output json 2>/dev/null)" \
      >/dev/null 2>&1 || true
  fi
done

# Deletion protection is on, so CloudFormation cannot delete the cluster until
# it is turned off. Turn it off only for this stack's own cluster, resolved
# from the stack, and only after the typed confirmation above.
cluster="$(aws cloudformation describe-stack-resource --stack-name "$STACK" --region "$REGION" \
           --logical-resource-id AuroraCluster \
           --query 'StackResourceDetail.PhysicalResourceId' --output text 2>/dev/null || true)"
if [ -n "$cluster" ] && [ "$cluster" != "None" ]; then
  echo "Turning off deletion protection on $cluster"
  aws rds modify-db-cluster --db-cluster-identifier "$cluster" --region "$REGION" \
    --no-deletion-protection --apply-immediately >/dev/null
fi

echo "Deleting stack"
aws cloudformation delete-stack --stack-name "$STACK" --region "$REGION"
aws cloudformation wait stack-delete-complete --stack-name "$STACK" --region "$REGION"
echo "Done. Stack deleted."
echo
echo "Not removed by this script (deliberately, they are account-level):"
echo "  - any AWS Continuum environment. It keeps billing: by default it scans every"
echo "    day (scanFrequency P1D), and each scan is charged per inference unit."
echo "  - the AWS Continuum collector and the AWS Config recorder it created"
echo
echo "If you are finished entirely, list and delete them:"
echo "  aws continuum list-environments --region $REGION"
echo "  aws continuum delete-environment --environment-id <id> --region $REGION"
echo "  aws continuum list-collectors --region $REGION"
echo "  aws continuum delete-collector --collector-id <id> --region $REGION"
echo "  aws continuum list-integrations --region $REGION"
echo "  aws continuum delete-integration --integration-id <id> --region $REGION"
echo "(These need AWS CLI 2.38.5 or later, the first release with the continuum commands.)"
