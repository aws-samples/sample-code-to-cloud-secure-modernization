# Deploy readiness — upstream `MonoToMicroCF.yaml`

| | |
|---|---|
| **Assessed** | 2026-11-05, statically. Nothing has been deployed. |
| **Target** | `aws-samples/unishop-monolith-to-microservices` @ `2ed240a`, `MonoToMicroAssets/MonoToMicroCF.yaml` |
| **Tools** | `cfn-lint 1.51.4`, `checkov 3.3.10` |
| **Verdict** | **Do not deploy as-is.** Three blockers, one of which violates this project's own threat model. |

Per **T-15**, the AWS context graph does not exist until the application is actually running on AWS,
so this template is on the critical path — no deploy means no graph, and no graph means the blog has
no differentiator. That makes it worth getting right before spending money on a scan.

---

## Blockers

### B-1 — Aurora MySQL 5.7 engine version is almost certainly refused

```yaml
Engine: aurora-mysql
EngineVersion: 5.7.mysql_aurora.2.11.2      # line 604
```

Aurora MySQL 2 (5.7-compatible) reached end of standard support. RDS is expected to reject this
engine version on a new cluster, which fails the stack.

**Fix:** bump to a supported Aurora MySQL 3 (8.0-compatible) version. Note this is not purely a
template edit — the application pins `mysql-connector-java:8.0.11`, and the MyBatis mapper SQL will
need a pass for 8.0 compatibility. *Verify the current supported version list against RDS at deploy
time rather than trusting a hardcoded value here.*

### B-2 — The template opens the application to the internet, which violates invariant I1

`checkov` **CKV_AWS_260**: a security group allows ingress from `0.0.0.0/0` to port 80.

This is the one that matters. Our own threat model, invariant **I1**, states the vulnerable app is
*never* reachable from the public internet by default. The upstream template does exactly the
opposite, and **T-01** — an internet-reachable app with known exploitable issues becoming a real attack
asset — is rated Critical precisely because of this combination.

It also confirms the **F-01** reachability prediction: an application with `permitAll()` on every
route, behind a security group open to the world. That is the finding the blog turns on, and it is
genuinely internet-reachable as upstream ships it.

**Fix, before any deploy:** replace the open ingress with either an IP allowlist scoped to the
presenter, or no ingress at all plus SSM Session Manager port-forwarding. The second is preferred and
is what the README already tells people to do. **This patch is not optional and not a style
preference — deploying without it breaks a stated invariant.**

### B-3 — Instance sizing is wrong for a demo that runs repeatedly

```yaml
DBInstanceClass: db.r6i.2xlarge          # line 622
ReplicationInstanceClass: dms.t3.medium  # line 687
```

An `r6i.2xlarge` Aurora instance plus a DMS replication instance is sized for the migration
demonstration this template was originally written for, not for a loop that will be re-run while we
iterate.

This compounds **T-14**: AWS Continuum for Code Vulnerabilities has no free tier and no spend cap,
and AWS's own worked example is $1,200/month for 1M lines plus 100 vulnerabilities. Paying for an
oversized database on top of that is avoidable.

**Fix:** smallest viable instance class. DMS is only needed for the monolith-to-microservices
migration narrative, which this post does not use — consider dropping it entirely.

---

## Non-blocking, but fix before publication

| # | Issue | Detail |
|---|---|---|
| N-1 | `ModernizationCloud9.yaml` is dead | Provisions `AWS::Cloud9::EnvironmentEC2`; Cloud9 is no longer available to new customers. It is only an optional IDE bootstrapper. Do not deploy it, and do not reference it in the post. |
| N-2 | `user:` is not a valid `cfn-init` files property | `cfn-lint` **E3009** ×5 (lines 477, 486, 501, 509, 515). The correct key is `owner`. Likely tolerated at deploy time, so file ownership is silently not being set as intended. Latent bug worth reporting upstream. |
| N-3 | AMI resolution may not match the installed packages | `LatestAmiId` resolves through SSM to a current Amazon Linux image, but the template installs `java-11-amazon-corretto-headless` by name. Confirm that package name still resolves on whatever AMI comes back. |
| N-4 | Same credential hardcoded in four places | `MasterUserPassword` on the Aurora cluster plus both DMS endpoints (`cfn-lint` **W2501** ×3), and again in the application's `application.properties`. One string, four locations. Good material for the post; a Holmes "Secrets and Credentials" finding regardless. |

---

## Baseline scanner results

Reproduce with `scripts/scan-baseline.sh`.

| Tool | Result |
|---|---|
| `cfn-lint` | 5 errors (E3009), 3 warnings (W2501 hardcoded password) |
| `checkov` | **20 failed, 0 passed** |

Checkov failures by resource type:

| Count | Resource |
|---|---|
| 12 | `AWS::S3::Bucket` |
| 3 | `AWS::EC2::SecurityGroup` |
| 2 | `AWS::RDS::DBCluster` |
| 1 | `AWS::EC2::SecurityGroupEgress` |
| 1 | `AWS::Logs::LogGroup` |
| 1 | `AWS::RDS::DBInstance` |

Distinct checks: `CKV_AWS_18`, `CKV_AWS_21`, `CKV_AWS_23`, `CKV_AWS_53`, `CKV_AWS_54`, `CKV_AWS_55`,
`CKV_AWS_56`, `CKV_AWS_96`, `CKV_AWS_118`, `CKV_AWS_158`, `CKV_AWS_162`, `CKV_AWS_260`.

### Why this table is useful to the post, not just to us

**Almost every one of these 20 findings is an infrastructure finding, and AWS Continuum for Code
Vulnerabilities cannot remediate any of them.** Remediation is code-only at GA: no security-group
changes, no S3 bucket policy changes, no KMS enablement, no IAM tightening.

That is a boundary the post should state rather than skirt. The honest framing is that Continuum
tells you *which code flaw is worth fixing first*, and these twenty infrastructure findings are a
different job for a different tool. A reader who expects the loop to fix their open security group
will otherwise be disappointed, and will say so in the comments.

---

## Order of operations

1. Patch B-2 first. Never deploy the open ingress, not even once, not even briefly.
2. Patch B-1 and B-3, then deploy to the sandbox account.
3. Confirm the application actually serves traffic over SSM port-forwarding.
4. Stand up the AWS Continuum collector in the same account and Region (T-15: the graph needs this).
5. Only then run the first scan, with a budget alarm already in place (T-14).
6. Record actuals against the predictions in `docs/findings-baseline.md`.

Steps 1 to 3 need a sandbox account and credentials. Nothing above this line has been deployed.
