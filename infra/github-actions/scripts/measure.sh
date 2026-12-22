#!/usr/bin/env bash
# Deploy target: <app-under-test repo>/.github/scripts/measure.sh
#
# Builds the tree and records the four deterministic metrics plus a CVE scan.
# Run once before the transformations and once after, identically.
#
# PHASE=before|after
set -euo pipefail

PHASE="${PHASE:?PHASE must be 'before' or 'after'}"
: "${APP_DIR:?APP_DIR must be set}"
OUT="${RUNNER_TEMP:-/tmp}/metrics"
mkdir -p "${OUT}"

# The baseline is Spring Boot 2.1 and builds only on 11; after the framework
# leg it needs 21. Try the expected JDK first but fall back, because which one
# applies is a result of the run rather than something to assume.
case "${PHASE}" in
  before) CANDIDATES=("${JAVA_HOME_11_X64:-}" "${JAVA_HOME_21_X64:-}") ;;
  after)  CANDIDATES=("${JAVA_HOME_21_X64:-}" "${JAVA_HOME_11_X64:-}") ;;
  *) echo "PHASE must be 'before' or 'after', got '${PHASE}'" >&2; exit 2 ;;
esac

USED_JDK=""
for jh in "${CANDIDATES[@]}"; do
  if [ -z "${jh}" ] || [ ! -d "${jh}" ]; then continue; fi
  echo "::group::build ${PHASE} with $("${jh}/bin/java" -version 2>&1 | head -1)"
  if ( cd "${APP_DIR}" && JAVA_HOME="${jh}" ./gradlew --no-daemon clean bootJar ); then
    USED_JDK="${jh}"
    echo "::endgroup::"
    break
  fi
  echo "::endgroup::"
  echo "::warning::build failed on ${jh}, trying the next JDK"
done

if [ -z "${USED_JDK}" ]; then
  echo "::error title=Build failed::Could not build the ${PHASE} tree on any installed JDK." >&2
  exit 1
fi

JAR="$(find "${APP_DIR}/build/libs" -name '*.jar' ! -name '*-plain.jar' -print | head -1)"
if [ -z "${JAR}" ]; then
  echo "::error::No bootJar found under ${APP_DIR}/build/libs" >&2
  exit 1
fi

BYTES="$(wc -c < "${JAR}" | tr -d ' ')"
# Anchor on '\.jar$' so the BOOT-INF/lib/ directory entry itself is not counted.
# Counting it is how a published figure came out one too high.
LIBS="$(unzip -l "${JAR}" | grep -cE 'BOOT-INF/lib/.+\.jar$' || true)"
SDKV1="$(unzip -l "${JAR}" | grep -cE 'BOOT-INF/lib/aws-java-sdk.*\.jar$' || true)"

# grype needs an explicit scheme and an absolute path; given a bare path it
# reports "sbom format not recognized" rather than scanning the archive.
grype "file:$(cd "$(dirname "${JAR}")" && pwd)/$(basename "${JAR}")" \
  -o json > "${OUT}/grype-${PHASE}.json"

( cd "${APP_DIR}" && JAVA_HOME="${USED_JDK}" ./gradlew --no-daemon \
    dependencies --configuration runtimeClasspath ) \
  > "${OUT}/deps-${PHASE}.txt" 2>&1 || true

python3 - "${PHASE}" "${JAR}" "${BYTES}" "${LIBS}" "${SDKV1}" "${USED_JDK}" <<'PY'
import json, os, subprocess, sys
phase, jar, byts, libs, sdkv1, jdk = sys.argv[1:7]
out = os.path.join(os.environ.get('RUNNER_TEMP', '/tmp'), 'metrics')
g = json.load(open(f'{out}/grype-{phase}.json'))

sev = {}
for m in g.get('matches') or []:
    s = ((m.get('vulnerability') or {}).get('severity') or 'Unknown').capitalize()
    sev[s] = sev.get(s, 0) + 1

# grype nests the database identity under descriptor.db.status; reading
# descriptor.db directly records null, which is how the first cloud run
# lost the one field that makes its advisory count interpretable.
db = ((g.get('descriptor') or {}).get('db') or {})
db = db.get('status') or db
try:
    ver = subprocess.run([f'{jdk}/bin/java', '-version'],
                         capture_output=True, text=True).stderr.splitlines()[0]
except Exception:
    ver = jdk

rec = {
    'phase': phase,
    'jar': os.path.basename(jar),
    'bytes': int(byts),
    # Both units, named. Every earlier document said '271 MB' for 284,200,444
    # bytes, which is 271.0 MiB and 284.2 MB -- the same jar reads as two
    # different sizes depending on which divisor a reader assumes.
    'megabytes': round(int(byts) / 1_000_000, 1),
    'mebibytes': round(int(byts) / 1_048_576, 1),
    'bundledLibraries': int(libs),
    'awsSdkV1Jars': int(sdkv1),
    'cveMatches': len(g.get('matches') or []),
    'bySeverity': sev,
    'grypeDb': {'built': db.get('built'), 'schemaVersion': db.get('schemaVersion'), 'from': db.get('from')},
    'builtWith': ver,
}
json.dump(rec, open(f'{out}/metrics-{phase}.json', 'w'), indent=2)
print(json.dumps(rec, indent=2))
PY
