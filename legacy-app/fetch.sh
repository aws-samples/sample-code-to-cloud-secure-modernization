#!/usr/bin/env bash
# Fetch the legacy application under test.
#
# This repository deliberately does NOT vendor the application source. See
# docs/findings-baseline.md section 5 for the reasoning: Open Source guidance
# says to reference the canonical source rather than bundle it, and keeping the
# outdated dependency manifest out of this repository avoids a standing
# Dependabot alert queue for dependencies pinned at old versions on purpose.
set -euo pipefail

UPSTREAM="https://github.com/aws-samples/unishop-monolith-to-microservices.git"
# Pinned. Do not float this to a branch - the findings baseline is read against
# this exact tree, and the whole point of the demo is a reproducible comparison.
PINNED_COMMIT="2ed240ac1740a49d936a596b71b54c3019e19e34"
DEST="${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/upstream}"

if [ -e "$DEST" ]; then
  echo "error: $DEST already exists. Remove it or pass a different destination." >&2
  exit 1
fi

echo "Cloning $UPSTREAM"
echo "  into   $DEST"
echo "  pinned $PINNED_COMMIT"
mkdir -p "$DEST"
git -C "$DEST" init -q
git -C "$DEST" remote add origin "$UPSTREAM"
git -C "$DEST" fetch -q --depth 1 origin "$PINNED_COMMIT"
git -C "$DEST" checkout -q FETCH_HEAD

ACTUAL="$(git -C "$DEST" rev-parse HEAD)"
if [ "$ACTUAL" != "$PINNED_COMMIT" ]; then
  echo "error: expected $PINNED_COMMIT, got $ACTUAL" >&2
  exit 1
fi

cat <<MSG

Fetched at the pinned commit.

  Application under test : $DEST/MonoToMicroLegacy
  Infrastructure         : $DEST/MonoToMicroAssets/MonoToMicroCF.yaml
  License                : sample code MIT-0 (LICENSE-SAMPLECODE), documentation
                           CC-BY-SA-4.0 (LICENSE); see LICENSE-SUMMARY

WARNING: this application has real, exploitable flaws - see
docs/findings-baseline.md. Deploy only into a dedicated sandbox account.

Do NOT deploy MonoToMicroAssets/ModernizationCloud9.yaml. It provisions
AWS::Cloud9::EnvironmentEC2 and Cloud9 is no longer available to new
customers, so it will fail. Nothing in this demo needs it.
MSG
