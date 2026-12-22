#!/usr/bin/env bash
# Deploy target: <app-under-test repo>/.github/scripts/run-leg.sh
#
# Runs one AWS Transform custom transformation against the checked-out tree.
#
# Deliberately NOT `set -e`: atx's exit code carries meaning and has to be
# inspected rather than aborted on.
set -uo pipefail

TD="${1:?usage: run-leg.sh <transformation-definition-name>}"
: "${APP_DIR:?APP_DIR must be set}"
: "${BUILD_CMD:?BUILD_CMD must be set}"
LIMIT="${LIMIT_MINUTES:-180}"
TMP="${RUNNER_TEMP:-/tmp}"

# Gradle toolchain discovery. The tree starts on Spring Boot 2.1, which will
# not build on 17+, and ends on a current Boot that needs 21. Handing Gradle
# both installations lets the agent retarget the toolchain without installing a
# JDK itself.
#
# This goes through GRADLE_OPTS as a system property, not an env var: the
# property name is `org.gradle.java.installations.paths` and a shell variable
# name cannot contain dots, so there is no ORG_GRADLE_PROJECT_ spelling of it.
if [ -n "${JAVA_HOME_11_X64:-}" ] && [ -n "${JAVA_HOME_21_X64:-}" ]; then
  export GRADLE_OPTS="${GRADLE_OPTS:-} -Dorg.gradle.java.installations.paths=${JAVA_HOME_11_X64},${JAVA_HOME_21_X64}"
  export JAVA_HOME="${JAVA_HOME_11_X64}"
fi

# additionalPlanContext is capped at 4096 characters including anything the
# service prepends. Passed as a config *file* rather than a `-g key=value`
# pair, because the value is multi-line and the key=value parser's handling of
# embedded newlines is undocumented.
#
# The path MUST carry the file:// scheme. A bare path is rejected with
# "Invalid configuration format. Must be file:// URL, JSON string, or
# key=value pairs" -- and the error arrives after the banner, so the run looks
# like it started. aws-samples/aws-transform-custom-samples records the same
# trap in its openshift-to-eks BENCHMARKS.md ("the run failed before starting,
# twice, on a CLI parsing rule"), which is a good reminder that reading the
# prior art is not the same as applying it.
CONFIG="${TMP}/atx-config.json"
python3 - "${CONFIG}" <<'PY'
import json, sys
context = """\
Target Java 21 and a current Spring Boot. Corretto 11 and Corretto 21 are both
installed and both are on Gradle's toolchain search path; prefer a Gradle
toolchain declaration over hardcoding a JDK path.

Preserve the authorization posture of
src/main/java/com/monoToMicro/security/ResourceServerConfig.java exactly: the
six-matcher permit list and the terminating anyRequest().authenticated(). The
class may be rewritten as the framework requires, since Spring Security 6+
removes WebSecurityConfigurerAdapter, but no endpoint may become more
permissive than it is today. That file is the subject of a separate security
exercise and a change in its effective posture invalidates it.

Keep the existing MyBatis mapper style. Do not migrate to another ORM.

The build command is authoritative. Report a compile failure rather than
working around it by deleting code or excluding a source set.\
"""
assert len(context) < 4096, len(context)
json.dump({"additionalPlanContext": context}, open(sys.argv[1], "w"), indent=2)
PY
rc=$?
if [ "${rc}" -ne 0 ]; then
  echo "::error title=Could not build plan context::python3 exited ${rc}" >&2
  exit "${rc}"
fi

echo "::group::atx custom def exec ${TD}"
echo "definition : ${TD}"
echo "path       : ./${APP_DIR}"
echo "build      : ${BUILD_CMD}"
echo "budget     : ${LIMIT} min"
echo "shell cap  : ${ATX_SHELL_TIMEOUT:-900}s"
echo "toolchains : ${JAVA_HOME_11_X64:-unset}, ${JAVA_HOME_21_X64:-unset}"
echo

# -x  non-interactive. Requires -t, which is why both are present.
# -t  trust all tools: there is no human on this runner to approve each one.
# -d  do not learn. An AWS-managed definition accumulates lessons from every
#     execution; a CI run must not mutate state that changes what a reader
#     reproducing this gets.
# --limit  the budget. atx exits 2 when it is spent and the run is RESUMABLE,
#     with work already committed. Wrapping atx in `timeout` instead loses that
#     distinction -- it is how a local run threw away 55 minutes of completed
#     work during post-migration verification.
atx custom def exec \
  -n "${TD}" \
  -p "./${APP_DIR}" \
  -c "${BUILD_CMD}" \
  -x -t -d \
  --limit "${LIMIT}" \
  -g "file://${CONFIG}"
rc=$?
echo "::endgroup::"

case "${rc}" in
  0)
    echo "${TD}: completed"
    ;;
  2)
    echo "::warning title=Budget exhausted::${TD} hit the ${LIMIT}-minute budget (exit 2). Committed work is kept and the run is resumable; re-dispatch with a larger limit_minutes to continue."
    ;;
  *)
    echo "::error title=Transformation failed::${TD} exited ${rc}"
    exit "${rc}"
    ;;
esac

# The CLI publishes no exit-code contract beyond this, so corroborate with the
# repository state rather than trusting the code alone.
echo "::group::commits produced by ${TD}"
git --no-pager log --oneline -5 || true
git --no-pager diff --stat 'HEAD~1..HEAD' 2>/dev/null || true
echo "::endgroup::"
