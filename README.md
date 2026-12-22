# Measuring what AWS Continuum and AWS Transform find in a legacy AWS sample application

A reproducible sandbox for answering one question with evidence rather than opinion:

> When you point AWS Continuum for code vulnerabilities at a real legacy application, what does it
> report — and how does that compare to what a dependency scanner, or a careful human reviewer,
> would have reported?

This repository is the harness, not the application. It stands up an isolated sandbox, points
Continuum at an AWS-published sample application that already contains genuinely exploitable flaws,
and records the result against predictions written down beforehand.

> [!WARNING]
> The application under test has real, exploitable weaknesses, including an authorization bypass
> reachable from every HTTP route and database credentials committed in plaintext. The templates here
> deploy it with **no public ingress by default** and a declared time-to-live. Do not deploy it into
> an account you care about, and do not expose it to the internet.

## What is actually here

| | |
|---|---|
| `legacy-app/fetch.sh` | Clones the application under test at a pinned commit. **No application source is vendored here** — see `legacy-app/README.md` for why. |
| `infra/legacy-stack.yaml` | Purpose-built sandbox: VPC, private app subnet, Aurora with a Secrets Manager-managed credential, IMDSv2 required, VPC flow logs, a budget, alarms and database events by email, and no inbound path unless you explicitly ask for one. |
| `infra/agent-space.yaml` | AWS Security Agent agent space, wired to the stack's own resources as environment context. |
| `infra/collector-access.yaml` | The IAM role AWS Continuum assumes to authorize an environment against a collector. Trust policy scoped to one environment ARN. |
| `infra/guard.sh` | Refuses to deploy outside an account allowlist you set, outside a supported Region, or without an explicit acknowledgement. |
| `infra/deploy.sh` | The deploy path: runs `guard.sh`, then deploys the sandbox with the `Project` and `TTLHours` tags that `ttl-check.sh` reads. |
| `infra/teardown.sh` | Removes only what the stack created, after you type the stack name. Lifts the Aurora cluster's deletion protection for that cluster alone, and says what it does not remove. |
| `infra/ttl-check.sh` | Reports which stacks are past their declared TTL, found by tag. Read-only. |
| `infra/github-oidc-role.yaml` | Act two's CI role: GitHub OIDC trust to one repository and ref, and the three AWS Transform custom actions the CLI uses, `ExecuteTransformation` scoped to the two definitions the workflow runs. No long-lived credential. |
| `infra/github-actions/` | Act two's workflow and scripts: an agent job with a read-only token, and a separate publish job with no AWS access. |
| `scripts/scan-baseline.sh` | Reproduces the `cfn-lint` / `checkov` / `detect-secrets` baseline. |
| `docs/findings-baseline.md` | **The substance.** Predictions written before scanning, then the actual results of three scans, including everywhere the predictions were wrong. |
| `docs/deploy-readiness.md` | Why the upstream application's own template is not safe to deploy as published. |
| `docs/act-two-results.md` | Act two: what AWS Transform custom changed, measured before and after, and how to rebuild each tree from public inputs (§9). |
| `docs/patches/` | The three patches that rebuild every measured tree from the upstream commit. |
| `docs/resources.md` | Every resource the templates create, and what the study creates outside CloudFormation. |
| `docs/threat-model.md` | The threat model for this repository, with every line citation checked by a test. |
| `scripts/check.sh`, `tests/` | Every static check, the control tests, and a mutation check proving each control test fails when its control is removed. |

## The honest headline

Across three scans of a ~5,200-line Java application:

| | Scan 1 | Scan 2 | Scan 3 (after fixes merged) |
|---|---|---|---|
| Findings | 33 | 31 | **11** |
| Critical | 4 | 3 | **0** |
| High | 13 | 10 | 2 |

Three results worth your attention before you adopt anything:

**We predicted 7 of the 33.** We had read the codebase line by line, built it, and written a
document about it first. Twenty-six findings were ones we never saw, including two critical IDOR
flaws in a controller we never opened.

**Not one of the 33 was a CVE or a version number.** The entire dependency picture — an
end-of-support AWS SDK, a 2013-era ORM with published CVEs, an EOL framework and runtime — was never
raised. The dependency-first list and the exploitability-first list turned out to be *disjoint*, not
differently ordered. If you are replacing a dependency scanner with this, you are not comparing like
with like.

**The automated fixes introduced two new high-severity defects of their own**, in a file the
remediation itself created, and the next scan caught them. Both halves of that matter.

`docs/findings-baseline.md` has the full accounting, including a defect the tool correctly found in
the one patch a human wrote.

## Running it

Prerequisites: an AWS sandbox account you are willing to put a vulnerable application in, the AWS
CLI, and AWS Continuum available in `us-east-1` or `us-west-2`.

```bash
# 1. Approve your sandbox account. There is no default; an empty allowlist refuses everything.
#    Edit ALLOWED_ACCOUNTS in infra/guard.sh and record what you verified about the account.

# 2. Acknowledge what you are deploying.
export AWS_REGION=us-east-1
export ACKNOWLEDGE_VULNERABLE_APP=I-UNDERSTAND-THIS-DEPLOYS-VULNERABLE-CODE

# 3. Check the guard refuses what it should before trusting it to allow what it should.
bash infra/guard.sh

# 4. Deploy the sandbox through deploy.sh, which runs the guard and applies the TTL tags.
#    NetworkExposure defaults to 'private' - no inbound path at all.
#    Confirm the subscription email AWS sends to ALERT_EMAIL, or alarms and database events are dropped.
ALERT_EMAIL=you@example.com TTL_HOURS=8 bash infra/deploy.sh my-continuum-sandbox

# 5. Fetch the application under test (not vendored here).
bash legacy-app/fetch.sh

# 6. Wire the agent space to the stack's resources as environment context.
bash scripts/wire-agent-space.sh

# 7. Watch the clock. This is a vulnerable application on a TTL.
bash infra/ttl-check.sh

# 8. When you are done.
bash infra/teardown.sh my-continuum-sandbox
```

Connecting a source repository and creating the Continuum environment can be done from the AWS CLI
for an Amazon S3 or GitLab source. A GitHub source is the exception: authorizing the GitHub App is
a browser flow and cannot be scripted. This study used GitHub. See
[Getting started with code vulnerabilities](https://docs.aws.amazon.com/continuum/latest/userguide/cv-getting-started.html).

### Act two: AWS Transform custom

Act two runs two AWS-managed transformations over the application, AWS SDK for Java v1 to v2 and
then Spring Boot and JDK, and measures the result. `docs/act-two-results.md` §9 rebuilds every
measured tree from public inputs. To run the agents yourself in CI, deploy
`infra/github-oidc-role.yaml` for your repository and copy `infra/github-actions/` into its
`.github/` directory. The workflow is dispatched by hand only, each leg runs under an
`atx --limit` agent-minute budget, and the result arrives as a pull request that a person merges.

## Five rules this repository follows

1. **No public ingress by default.** `NetworkExposure` is `private`. The `edge-allowlist` mode
   requires an explicit CIDR and refuses `0.0.0.0/0`; its default is an RFC 5737 documentation
   address that routes nowhere, so forgetting to set it fails closed.
2. **No long-lived AWS credentials.** CI federates with OIDC. `guard.sh` warns if you are using an
   IAM user.
3. **Nothing is planted.** Every weakness under study is pre-existing in the upstream application.
   We are not authoring exploitable code and publishing it.
4. **Predictions are written before scans, and wrong ones are kept.** The value of
   `docs/findings-baseline.md` is largely in the rows where we were wrong.
5. **A TTL is a TTL.** Our own first deployment ran 15 hours past an 8-hour TTL because nothing
   computed the deadline. `infra/ttl-check.sh` exists because of that, and the story is in its header
   comment.

## Costs

AWS Continuum prices context per million lines of code, so this sample deliberately scans ~5,200
lines rather than the upstream repository's ~105,000 — nearly all of which is vendored third-party
JavaScript carrying none of the findings. A Continuum environment starts a billed scan when it is
created, even when set to manual-only, and by default scans again every day (`scanFrequency`
`P1D`). Set `PT0H` to stop the daily scan, and delete the environment when you are finished:
`infra/teardown.sh` prints the commands, because the environment outlives the stack.

AWS Transform custom bills per agent-minute. Each act-two leg runs under an `atx --limit` budget,
and the workflow's job timeout bounds the whole run.

`infra/legacy-stack.yaml` creates a budget alarm. The sandbox itself is a small EC2 instance, one
NAT gateway, and an Aurora cluster, plus two KMS keys and two CloudWatch alarms; tear it down when
you are finished. `docs/resources.md` lists everything it creates.

## Security

See [SECURITY.md](SECURITY.md) for how to report a security issue in **this repository**.

Do not report vulnerabilities in the application under test. They are known, they are upstream's,
and they are the subject of the study.
