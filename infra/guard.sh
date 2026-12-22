#!/usr/bin/env bash
# Pre-deploy guard. Enforces invariant I2 and mitigates threat T-07.
#
# This is the control that stops an application with known, exploitable issues being
# deployed somewhere it should not be. infra/deploy.sh and scripts/wire-agent-space.sh
# run it before they deploy anything, and it can be run on its own. Read-only: it
# inspects and refuses, it never changes anything.
set -euo pipefail

# Accounts explicitly approved to run this sample. There is deliberately NO
# default: an empty allowlist refuses everything, so a mistake fails closed.
#
# Set it to the sandbox account you intend to use, and record in your own fork
# what you verified about that account before approving it. The checks worth
# making, in rough order of importance:
#
#   - It is a dedicated sandbox. This stack deploys an application with real,
#     documented, exploitable flaws.
#   - It is not an organization management account with member accounts beneath
#     it. This script refuses that case outright.
#   - You know what else is running there, because teardown.sh removes only what
#     this stack created and will leave anything else untouched.
#
# Keeping the list in the file rather than accepting whatever account the caller
# happens to be pointed at is the point: approving a new one should be a visible
# change in version control. For that reason this is NOT read from the
# environment: an exported variable would let any shell approve any account.
#
# Space-separated 12-digit account IDs, for example:
#   ALLOWED_ACCOUNTS="123456789012"   # sandbox; verified <date>: <what you checked>
ALLOWED_ACCOUNTS=""

# AWS Continuum for code vulnerabilities is only available in these two regions.
ALLOWED_REGIONS="us-east-1 us-west-2"

red()  { printf '\033[31m%s\033[0m\n' "$*"; }
ylw()  { printf '\033[33m%s\033[0m\n' "$*"; }
grn()  { printf '\033[32m%s\033[0m\n' "$*"; }

fail() { red "REFUSING TO DEPLOY"; red "  $*"; exit 1; }

command -v aws >/dev/null || fail "aws CLI not found"

ACCOUNT="$(aws sts get-caller-identity --query Account --output text)"
ARN="$(aws sts get-caller-identity --query Arn --output text)"
REGION="${AWS_REGION:-$(aws configure get region || true)}"

echo "Caller : $ARN"
echo "Account: $ACCOUNT"
echo "Region : ${REGION:-<unset>}"
echo

# --- account allowlist (I2) -------------------------------------------------
if ! printf '%s' "$ALLOWED_ACCOUNTS" | tr ' ' '\n' | grep -qx "$ACCOUNT"; then
  fail "Account $ACCOUNT is not in the allowlist ($ALLOWED_ACCOUNTS).
  This stack deploys an application with documented, exploitable flaws.
  To approve a new account, add it to ALLOWED_ACCOUNTS in infra/guard.sh WITH
  a comment recording what you verified, and commit that."
fi

# --- region -----------------------------------------------------------------
if ! printf '%s' "$ALLOWED_REGIONS" | tr ' ' '\n' | grep -qx "${REGION:-none}"; then
  fail "Region '${REGION:-<unset>}' is not supported.
  AWS Continuum for code vulnerabilities is only in: $ALLOWED_REGIONS
  Deploying elsewhere means no context graph, which is the whole demo (T-15)."
fi

# --- refuse an organization management account WITH members -----------------
# A management account that sits above member accounts has org-wide blast
# radius. One with no members does not, which is why this checks for members
# rather than for the role.
MASTER="$(aws organizations describe-organization \
            --query Organization.MasterAccountId --output text 2>/dev/null || echo none)"
if [ "$MASTER" = "$ACCOUNT" ]; then
  MEMBERS="$(aws organizations list-accounts --query 'length(Accounts)' --output text 2>/dev/null || echo 1)"
  if [ "$MEMBERS" -gt 1 ]; then
    fail "$ACCOUNT is the management account of an organization with $MEMBERS accounts.
  Deploying an exploitable application here puts every member account in the
  blast radius. Use a dedicated member account instead."
  fi
  ylw "NOTE: $ACCOUNT is an organization management account, but it is the only"
  ylw "      account in the organization, so there is no org-wide blast radius."
fi

# --- warn on a long-lived credential (I3) -----------------------------------
case "$ARN" in
  *":user/"*)
    ylw "NOTE: you are authenticated as an IAM user, i.e. a long-lived credential."
    ylw "      Invariant I3 forbids these in CI. Fine for a manual deploy; the"
    ylw "      GitHub Actions path must federate with OIDC instead."
    ;;
esac

# --- acknowledgement (T-07) -------------------------------------------------
if [ "${ACKNOWLEDGE_VULNERABLE_APP:-}" != "I-UNDERSTAND-THIS-DEPLOYS-VULNERABLE-CODE" ]; then
  fail "Set ACKNOWLEDGE_VULNERABLE_APP first:
    export ACKNOWLEDGE_VULNERABLE_APP=I-UNDERSTAND-THIS-DEPLOYS-VULNERABLE-CODE
  The CloudFormation template asserts the same thing independently, so this is
  belt and braces on purpose."
fi

grn "Guard passed. Account and region approved."
echo
ylw "Reminders before you deploy:"
cat <<'MSG'
  - NetworkExposure defaults to 'private'. Only use 'edge-allowlist' with a
    single presenter address, and never 0.0.0.0/0 (blocker B-2, invariant I1).
  - Tear the stack down when you are finished. Invariant I5, threat T-10: a
    vulnerable application left running unattended is the bad case.
  - An AWS Continuum collector, if you create one, creates an AWS Config
    configuration recorder in the account. That is account-level state:
    infra/teardown.sh does not remove it. The agent space does not create one.
  - A Continuum environment starts a scan when you create it and, by default,
    scans again every day (scanFrequency P1D). Each scan is billed. Set
    scanFrequency to PT0H for manual-only, and delete the environment when
    you are done. See README, "Costs".
MSG
