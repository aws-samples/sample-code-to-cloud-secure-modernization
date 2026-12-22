#!/usr/bin/env bash
# Deploy target: <app-under-test repo>/.github/scripts/compare.sh
#
# Turns the two measurement files into the run summary. Deliberately states the
# grype database build date next to the CVE numbers: the first four metrics are
# deterministic and reader-checkable, the CVE count is not -- it moves with the
# vulnerability database, so a figure quoted without its database date is not
# reproducible.
set -euo pipefail

OUT="${RUNNER_TEMP:-/tmp}/metrics"
SUMMARY="${GITHUB_STEP_SUMMARY:-/dev/stdout}"

python3 - "${OUT}" >> "${SUMMARY}" <<'PY'
import json, os, sys
out = sys.argv[1]

def load(p):
    try:
        return json.load(open(f'{out}/metrics-{p}.json'))
    except FileNotFoundError:
        return None

b, a = load('before'), load('after')
if not b or not a:
    missing = 'before' if not b else 'after'
    print(f"\n> Only one measurement exists (`{missing}` is missing), so no comparison was produced.\n")
    raise SystemExit(0)

def delta(x, y, unit='', pct=False):
    d = y - x
    s = f"{d:+,}{unit}"
    if pct and x:
        s += f" ({d / x * 100:+.1f}%)"
    return s if d else "no change"

print("\n### Measured result\n")
print("| Metric | Before | After | Change |")
print("|---|---|---|---|")
print(f"| Fat jar | {b['megabytes']} MB | {a['megabytes']} MB | {delta(b['bytes'], a['bytes'], ' B', pct=True)} |")
print(f"| Bundled libraries | {b['bundledLibraries']} | {a['bundledLibraries']} | {delta(b['bundledLibraries'], a['bundledLibraries'])} |")
print(f"| `aws-java-sdk` v1 jars | {b['awsSdkV1Jars']} | {a['awsSdkV1Jars']} | {delta(b['awsSdkV1Jars'], a['awsSdkV1Jars'])} |")
print(f"| **CVE matches** | **{b['cveMatches']}** | **{a['cveMatches']}** | {delta(b['cveMatches'], a['cveMatches'])} |")

order = ['Critical', 'High', 'Medium', 'Low', 'Negligible', 'Unknown']
keys = [k for k in order if k in b['bySeverity'] or k in a['bySeverity']]
for k in keys:
    x, y = b['bySeverity'].get(k, 0), a['bySeverity'].get(k, 0)
    print(f"| — {k} | {x} | {y} | {delta(x, y)} |")

print(f"\nBuilt with: `{b['builtWith']}` → `{a['builtWith']}`")

db_b, db_a = b.get('grypeDb') or {}, a.get('grypeDb') or {}
print(f"\n> CVE counts came from the grype database built `{db_b.get('built')}` "
      f"(before) and `{db_a.get('built')}` (after). The first three metrics are "
      f"deterministic and a reader can check them; the CVE count is not, so "
      f"restate these dates on any re-run.")

if db_b.get('built') != db_a.get('built'):
    print("\n> ⚠️ The database changed between the two scans, so part of the CVE "
          "delta may be database drift rather than a change in the artifact.")

# Guard against the specific trap this exercise found: removing the SDK uber-jar
# shrinks the artifact dramatically while leaving every serious CVE in place,
# because they live in the framework, not the SDK. A reader who measures only
# size would draw the wrong conclusion.
if a['bytes'] < b['bytes'] * 0.5 and a['cveMatches'] >= b['cveMatches']:
    print("\n> **Note:** the artifact shrank by more than half and the CVE count "
          "did not improve. That is the expected outcome of migrating the SDK "
          "without the framework — jar size and dependency count are not "
          "security metrics. Run the framework leg before reading this as a "
          "security result.")
PY
