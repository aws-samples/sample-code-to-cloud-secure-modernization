#!/usr/bin/env bash
# Report which project stacks are past their declared TTL. Invariant I5.
#
# Why this exists
# ---------------
# I5 says a stack running an application with known issues carries a TTL and gets torn down.
# infra/deploy.sh and scripts/wire-agent-space.sh tag their stacks TTLHours, and
# teardown.sh can remove a stack - but NOTHING computed the deadline, so nothing
# could tell you the TTL had passed.
#
# It passed. The first deploy ran 15h50m past an 8-hour TTL (2026-11-06 22:48Z
# to 2026-11-07 22:38Z) and was noticed only because someone looked by hand.
# An invariant that depends on remembering is not an invariant.
#
# CloudFormation has no "now plus N hours" function, so a template cannot output
# its own deadline. The deadline has to be derived from the stack's CreationTime
# at read time, which is what this does.
#
# Read-only. It reports and sets an exit code; it never deletes anything.
# Wire it into CI or a cron if you want enforcement rather than a reminder.
set -euo pipefail

REGION="${AWS_REGION:-$(aws configure get region || echo us-east-1)}"
# Project stacks are found by their Project tag, which infra/deploy.sh and
# scripts/wire-agent-space.sh apply. An earlier version checked two hard-coded
# stack names, so a stack deployed under any other name was reported as "not
# deployed" and the script exited 0: a clean result from checking nothing.
# Set STACKS to check specific names instead.
PROJECT_TAG="code-to-cloud-secure-modernization"
if [ -z "${STACKS:-}" ]; then
  STACKS="$(aws cloudformation describe-stacks --region "$REGION" \
    --query "Stacks[?Tags[?Key=='Project' && Value=='${PROJECT_TAG}']].StackName" \
    --output text)"
fi

RED=$'\033[31m'; YEL=$'\033[33m'; GRN=$'\033[32m'; OFF=$'\033[0m'
overdue=0
checked=0

for stack in $STACKS; do
  if ! info="$(aws cloudformation describe-stacks --stack-name "$stack" \
                 --region "$REGION" \
                 --query 'Stacks[0].{C:CreationTime,S:StackStatus,T:Tags}' \
                 --output json 2>/dev/null)"; then
    printf '  %-32s %s\n' "$stack" "not deployed"
    continue
  fi
  checked=$((checked + 1))

  # The python below is single-quoted for the shell, so it must contain no
  # single quotes of its own - hence trunc() instead of inline split(".").
  verdict="$(printf '%s' "$info" | python3 -c '
import json, sys, datetime

def trunc(td):
    return str(td).split(".")[0]

d = json.load(sys.stdin)
created = datetime.datetime.fromisoformat(d["C"].replace("Z", "+00:00"))
tags = d.get("T") or []
ttl_hours = next((t["Value"] for t in tags if t["Key"] == "TTLHours"), None)
now = datetime.datetime.now(datetime.timezone.utc)
age = now - created

if ttl_hours is None:
    # No TTL tag is itself a finding: I5 applies to every stack in this project.
    print("UNTAGGED\tno TTLHours tag\tage " + trunc(age))
    raise SystemExit

deadline = created + datetime.timedelta(hours=float(ttl_hours))
over = now - deadline
suffix = "age " + trunc(age) + " / ttl " + str(ttl_hours) + "h"
if over.total_seconds() > 0:
    print("OVERDUE\tby " + trunc(over) + "\t" + suffix)
else:
    print("OK\t" + trunc(-over) + " remaining\t" + suffix)
')"

  state="$(printf '%s' "$verdict" | cut -f1)"
  detail="$(printf '%s' "$verdict" | cut -f2)"
  extra="$(printf '%s' "$verdict" | cut -f3)"

  case "$state" in
    OVERDUE)  printf '  %s%-9s%s %-32s %-24s %s\n' "$RED" "OVERDUE" "$OFF" "$stack" "$detail" "$extra"; overdue=$((overdue + 1)) ;;
    UNTAGGED) printf '  %s%-9s%s %-32s %-24s %s\n' "$YEL" "UNTAGGED" "$OFF" "$stack" "$detail" "$extra"; overdue=$((overdue + 1)) ;;
    *)        printf '  %s%-9s%s %-32s %-24s %s\n' "$GRN" "OK" "$OFF" "$stack" "$detail" "$extra" ;;
  esac
done

echo
if [ "$checked" -eq 0 ]; then
  echo "No stacks tagged Project=$PROJECT_TAG in $REGION."
  echo "A stack deployed without infra/deploy.sh carries no tags and is invisible here;"
  echo "check for one with: aws cloudformation describe-stacks --region $REGION"
  exit 0
fi

if [ "$overdue" -gt 0 ]; then
  cat <<MSG
${RED}$overdue stack(s) past TTL or untagged.${OFF}

Invariant I5: a stack running an application with known, exploitable issues does not sit
unattended. Tear it down with:

  AWS_REGION=$REGION bash infra/teardown.sh <stack-name>

Deliberately NOT torn down automatically. Deleting someone's running environment
on a timer is its own kind of incident, and this script is read-only by design.
MSG
  exit 1
fi

echo "${GRN}All checked stacks are within their declared TTL.${OFF}"
