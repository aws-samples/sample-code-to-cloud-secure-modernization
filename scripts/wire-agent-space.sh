#!/usr/bin/env bash
# Deploy the Security Agent agent space, wired to a deployed application stack.
#
# Reads the application stack's physical resource ids and passes them to
# infra/agent-space.yaml as parameters. See the Rationale block in that template
# for why this is parameters rather than Fn::ImportValue: the study tears the
# application stack down and redeploys it in a second network topology
# while the agent space stays put, and CloudFormation will not delete a stack
# whose exports are imported.
#
# Runs infra/guard.sh first, so it refuses the same things a deploy refuses.
set -euo pipefail

APP_STACK="${APP_STACK:-c2c-secure-modernization}"
AGENT_STACK="${AGENT_STACK:-c2c-agent-space}"
TTL_HOURS="${TTL_HOURS:-24}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/.." && pwd)"
TEMPLATE="$REPO/infra/agent-space.yaml"

# Invariant I2: never deploy this anywhere but an approved sandbox.
echo "== guard =="
bash "$REPO/infra/guard.sh"

REGION="${AWS_REGION:-$(aws configure get region)}"

echo
echo "== reading $APP_STACK =="
# One API call, then pick resources out of it by logical id. Using the logical
# ids rather than resource types is deliberate: a type lookup would silently
# pick the wrong subnet or security group if the template grows another one.
RESOURCES_JSON="$(aws cloudformation list-stack-resources \
  --stack-name "$APP_STACK" --region "$REGION" \
  --query 'StackResourceSummaries[].{L:LogicalResourceId,P:PhysicalResourceId}' \
  --output json)"

pid() {
  local logical="$1" value
  value="$(printf '%s' "$RESOURCES_JSON" \
    | python3 -c "import json,sys; d=json.load(sys.stdin); print(next((r['P'] for r in d if r['L']==sys.argv[1]), ''))" "$logical")"
  if [ -z "$value" ]; then
    echo "error: $APP_STACK has no resource with logical id '$logical'." >&2
    echo "       Is \$APP_STACK pointing at the right stack?" >&2
    exit 1
  fi
  printf '%s' "$value"
}

VPC_ID="$(pid Vpc)"
APP_SG="$(pid AppSecurityGroup)"
DB_SG="$(pid DbSecurityGroup)"
APP_SUBNET="$(pid AppSubnet)"
DB_SUBNET_A="$(pid DbSubnetA)"
DB_SUBNET_B="$(pid DbSubnetB)"
APP_LOGS="$(pid AppLogGroup)"
FLOW_LOGS="$(pid FlowLogGroup)"
CONTEXT_BUCKET="$(pid ContextBucket)"
LOG_BUCKET="$(pid LogBucket)"
APP_ROLE="$(pid AppRole)"

cat <<SUMMARY

Wiring this AWS context into agent space '$AGENT_STACK':

  VPC             $VPC_ID
  security groups $APP_SG (app), $DB_SG (db)
  subnets         $APP_SUBNET (app), $DB_SUBNET_A, $DB_SUBNET_B (db)
  log groups      $APP_LOGS
                  $FLOW_LOGS
  S3 buckets      $CONTEXT_BUCKET
                  $LOG_BUCKET
  IAM role        $APP_ROLE

  region          $REGION
  TTL             ${TTL_HOURS}h (invariant I5 - tear down with infra/teardown.sh)

SUMMARY

echo "== deploying $AGENT_STACK =="
# Stack-level tags, not just resource tags. infra/ttl-check.sh reads TTLHours
# off the STACK, and the first version of this script only tagged the agent-space
# resource - so the stack was invisible to TTL tracking until the checker caught it.
aws cloudformation deploy \
  --template-file "$TEMPLATE" \
  --stack-name "$AGENT_STACK" \
  --region "$REGION" \
  --no-fail-on-empty-changeset \
  --tags \
    Project=code-to-cloud-secure-modernization \
    Owner=your-github-user \
    TTLHours="$TTL_HOURS" \
    ContainsVulnerableCode=true \
  --parameter-overrides \
    AcknowledgeVulnerableApp="${ACKNOWLEDGE_VULNERABLE_APP:-}" \
    AgentSpaceName="$AGENT_STACK" \
    TargetStackName="$APP_STACK" \
    TtlHours="$TTL_HOURS" \
    VpcId="$VPC_ID" \
    AppSecurityGroupId="$APP_SG" \
    DbSecurityGroupId="$DB_SG" \
    AppSubnetId="$APP_SUBNET" \
    DbSubnetAId="$DB_SUBNET_A" \
    DbSubnetBId="$DB_SUBNET_B" \
    AppLogGroupName="$APP_LOGS" \
    FlowLogGroupName="$FLOW_LOGS" \
    ContextBucketName="$CONTEXT_BUCKET" \
    LogBucketName="$LOG_BUCKET" \
    AppRoleName="$APP_ROLE"

echo
echo "== outputs =="
aws cloudformation describe-stacks --stack-name "$AGENT_STACK" --region "$REGION" \
  --query 'Stacks[0].Outputs[].{Key:OutputKey,Value:OutputValue}' --output table
