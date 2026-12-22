# Findings baseline — the hypothesis AWS Continuum will confirm or refute

| | |
|---|---|
| **Status** | Hypothesis. Nothing here has been confirmed by a scan yet. |
| **Target** | `aws-samples/unishop-monolith-to-microservices` @ `2ed240a`, directory `MonoToMicroLegacy/` |
| **Read on** | 2026-11-05, by inspection of the upstream source |
| **Purpose** | Write down what we *expect* before we scan, so the post reports what the tooling actually found rather than what we went looking for |

---

## 1. Why this document exists first

The blog's claim is that proof of exploitability is a better input to modernization than a
dependency diff. That claim is only interesting if the two lists genuinely differ.

So before running anything, we record our own read of the codebase: which findings we expect a
scanner to raise, and which of those we expect to be *reachable*. Then AWS Continuum runs, and the
post reports the delta between this table and its output — including the places where we were
wrong. If we scan first and write the hypothesis afterwards, the post becomes a tautology.

**This table is a prediction. Expect to be wrong in at least a couple of rows, and say so.**

## 2. The headline: nothing needs to be planted

The original plan assumed we would need to plant vulnerabilities in a clean app. Inspection of
`MonoToMicroLegacy/` shows that is unnecessary. The application already carries a genuinely
exploitable authorization flaw, hardcoded credentials, a development tool shipped into the
production artifact, and nine EOL dependency groups.

This matters well beyond convenience:

- **No "intentionally vulnerable code" problem.** We are not authoring exploitable code and
  publishing it. We are pointing a scanner at an application AWS already publishes.
- **No fork to maintain**, and nothing redistributed. The upstream's sample code is MIT-0 and its
  documentation CC-BY-SA-4.0 (`LICENSE-SUMMARY` upstream); fetching rather than vendoring means
  neither is copied here. The upstream is AWS workshop code and does not describe itself as
  vulnerable: everything below is what inspection and the scans observed.
- **Threat T-12 largely dissolves** and **T-13 (Dependabot alerts becoming SEV-2 tickets) disappears
  entirely**, because the old dependency manifest never enters our repository. See §5.

## 3. The predicted findings

Reachability is judged from the HTTP entry points in `src/main/java/com/monoToMicro/rest/controller/`
(six controllers) through to the data layer.

| # | Finding | CWE | Location | Reachable from the internet? | Why we think so |
|---|---|---|---|---|---|
| **F-01** | `@EnableResourceServer` is declared and then every route is opened: `.authorizeRequests().anyRequest().permitAll()` | CWE-862 | `security/ResourceServerConfig.java` | **Yes — expected CRITICAL** | OAuth2 resource-server support is switched on and then neutralised in the same class. All six controllers sit behind it, and the app is published on an EC2 instance reachable through the VPC's internet gateway. This is the finding the whole post turns on. |
| **F-02** | Database username and password committed in plaintext | CWE-798 | `src/main/resources/application.properties` | Yes, in the built artifact | `spring.datasource.username: MonoToMicroUser` / `spring.datasource.password: MonoToMicroPassword`. Ships inside the jar. Reachable by anyone who obtains the artifact, and by F-01 chained with any file-read primitive. |
| **F-03** | `spring-boot-devtools` declared as `implementation` rather than `developmentOnly`, so it is packaged into the production jar | CWE-489 | `build.gradle` | Likely | Devtools in a production artifact is a real exposure, not a style problem. Worth watching whether a dependency-only scanner misses this entirely, because the *version* is fine — only the *scope* is wrong. |
| **F-04** | `spring-boot-starter-actuator` on Spring Boot 2.1 defaults, with F-01 removing any authorization in front of it | CWE-200 | `build.gradle` + F-01 | Likely | Boot 2.1-era actuator exposure, compounded by F-01. Interesting precisely because its severity depends on another finding. |
| **F-05** | MyBatis 3.2.2 (2013) and mybatis-spring 1.2.2 | published CVEs | `build.gradle` | **No — we predict NOT reachable** | **The most important row in this table.** Every mapper in `src/main/resources/.../mappers/` uses parameterised `#{}` placeholders. There is no `${}` string interpolation anywhere in the mapper XML. So the dependency is old and every scanner will flag it, but the injection path those CVEs describe is not present in this code. This is the deferred-upgrade example the post needs. |
| **F-06** | AWS SDK for Java **v1** `1.11.567`, including the monolithic `aws-java-sdk` *and* `aws-java-sdk-osgi` alongside the individual modules | end of support | `build.gradle` | n/a — tech debt | SDK v1 is end-of-support. Also the direct target of the `AWS/java-aws-sdk-v1-to-v2` managed transformation, so it is a natural second act for the modernization step. |
| **F-07** | `spring-security-jwt` 1.0.9.RELEASE (deprecated), `spring-security-crypto` 5.1.2.RELEASE, `spring-security-oauth2-autoconfigure` unpinned, `spring-cloud-starter-oauth2` 2.0.1.RELEASE | published CVEs | `build.gradle` | Partly | The OAuth2 stack is present but F-01 means none of it is enforced. Expect the context graph to *downgrade* some of these: an unenforced auth library is a smaller risk than an enforced one with a bypass. |
| **F-08** | `mysql-connector-java` 8.0.11, `javax.mail` 1.4.7 (2013), `jaxb-core`/`jaxb-impl` 2.2.11 | published CVEs | `build.gradle` | Varies | Ordinary dependency age. Included to give the ranking something to sort. |
| **F-09** | Spring Boot 2.1.0/2.1.6 and `sourceCompatibility = 1.8`, deployed onto Corretto 11 | EOL platform | `build.gradle`, `MonoToMicroCF.yaml` | n/a — platform | Note the mismatch: source level 8, runtime JVM 11. That is a very common real-world state and a good thing for the post to name. |

## 3a. Infrastructure findings (added 2026-11-05 after scanning the template)

These were not in the first pass. They come from `cfn-lint` and `checkov` against
`MonoToMicroAssets/MonoToMicroCF.yaml` and are recorded in `docs/deploy-readiness.md`.

| # | Finding | Location | Note |
|---|---|---|---|
| **F-10** | Security group allows ingress from `0.0.0.0/0` to port 80 | `MonoToMicroCF.yaml` | `CKV_AWS_260`. **Confirms F-01 is genuinely internet-reachable as upstream ships it**, and simultaneously violates invariant I1. Must be patched before any deploy. |
| **F-11** | Same database password hardcoded three more times in the IaC | `MonoToMicroCF.yaml` lines 606, 637, 651 | `cfn-lint` W2501 x3: Aurora `MasterUserPassword` and both DMS endpoints. With F-02 that is one credential string in four places across app and infrastructure. |
| **F-12** | Aurora not encrypted at rest; no IAM database authentication | `MonoToMicroCF.yaml` | `CKV_AWS_96`, `CKV_AWS_162` |
| **F-13** | S3 buckets lack encryption, versioning, access logging and public-access blocks; CloudWatch log group unencrypted | `MonoToMicroCF.yaml` | 12 S3 failures plus `CKV_AWS_158` |

**20 checkov failures, 0 passes.** The important point for the post: **almost all of these are
infrastructure findings, and AWS Continuum for Code Vulnerabilities cannot remediate any of them** -
remediation is code-only at GA. That boundary belongs in the post rather than being skirted.

## 3b. Verification against the fetched tree and the built artifact (2026-11-06)

The tree was fetched at `2ed240a` and **built** (`./gradlew bootJar`, Corretto 11, Gradle 7.4 —
`BUILD SUCCESSFUL`). Predictions were then checked against both the source and the resulting jar.

**Three confirmed, one refuted.** The refutation is the most useful row in this document and is
written up below rather than quietly corrected.

| # | Predicted | Result | Evidence |
|---|---|---|---|
| **F-01** | `@EnableResourceServer` then `permitAll()` | **Confirmed** | `security/ResourceServerConfig.java` is 17 lines and does nothing else: `@EnableResourceServer` on the class, then `http.requestMatchers().and().authorizeRequests().anyRequest().permitAll().and().cors()`. Six controllers sit behind it (`Basket`, `Core`, `DataReplication`, `Health`, `Unicorn`, `User`). |
| **F-02** | plaintext DB credentials, shipped in the artifact | **Confirmed, including in the jar** | `application.properties` lines 6-7. Extracted from the built jar at `BOOT-INF/classes/application.properties` — the credential is in the shipped artifact, not just the repo. |
| **F-03** | devtools packaged into the production jar | **REFUTED — see below** | `jar tf` finds **0** devtools entries. |
| **F-05** | MyBatis flagged but **not** reachable | **Confirmed** | Across all three mappers (`HealthMapper.xml`, `UserMapper.xml`, `UnicornMapper.xml`): **0 occurrences of `${}`**, **13 of `#{}`**. Every statement is parameterised. |

### F-03 was our own false positive, and that is worth printing

We predicted that `implementation("org.springframework.boot:spring-boot-devtools")` — declared in the
wrong scope, where `developmentOnly` belongs — would put devtools in the production jar (CWE-489).

It does not. The dependency **is** real and resolves on the compile classpath
(`org.springframework.boot:spring-boot-devtools -> 2.1.6.RELEASE`), and `build.gradle` never sets
`excludeDevtools`. But the Spring Boot Gradle plugin's `bootJar` task **excludes devtools by
default**, so the packaged artifact is clean. The non-idiomatic declaration is real; the consequence
we attached to it is not.

This belongs in the post. The article's claim is that proof beats inference — and here *our own*
inference produced exactly the kind of finding we criticise: read from a manifest, plausible,
severity-rated, and wrong, because nobody checked the artifact. A scanner reading `build.gradle`
would make the identical mistake. **One line of `jar tf` settles it.** That is the thesis
demonstrated against ourselves, which is more persuasive than demonstrating it against a straw man.

It also sets the standard for the rest of this document: no finding is reported as confirmed on a
manifest read alone.

### New findings, surfaced only by building

| # | Finding | Location | Why it matters |
|---|---|---|---|
| **F-14** | `jaxb-core` / `jaxb-impl` 2.2.11 POMs declare `com.sun:tools:jar` with `systemPath` `${tools.jar}`, which Gradle rejects: *"must specify an absolute path"* | build log, both POMs | `tools.jar` **was removed from the JDK in Java 9**. These 2014-era POMs are structurally unresolvable on any modern JDK. The build survives it as a warning, but it is a concrete, visible symptom of EOL dependencies — better evidence than a CVE list, because it is a failure you can watch happen. |
| **F-15** | The Gradle 7.4 build uses features *"making it incompatible with Gradle 8.0"* | build log | A second, independent modernization axis beside the Java and Spring versions. |
| **F-16** | The fat jar is **271 MB** with **263 bundled libraries** (recorded as 264 until 2026-11-08; the old count included the `BOOT-INF/lib/` directory entry), of which **175 are AWS SDK v1 jars** | `build/libs/MonoToMicroLegacy-0.0.1-SNAPSHOT.jar` | Two-thirds of the dependency count is a single end-of-support SDK, pulled in three ways at once (monolithic `aws-java-sdk`, `aws-java-sdk-osgi`, and individual modules — F-06). This is the number that motivates `AWS/java-aws-sdk-v1-to-v2` far better than "SDK v1 is EOL" does. |
| **F-17** | `DataReplicationController.java` compiles with unchecked/unsafe operation warnings; the build also reports deprecated API use | `src/main/java/com/monoToMicro/rest/controller/` | Minor, recorded for completeness. |

### The detail worth putting in the post

Line 5 of the same properties file is:

```
spring.datasource.url: jdbc:mysql://${MONO_TO_MICRO_DB_ENDPOINT}:3306/unishop?...
```

The **host** is externalised through an environment placeholder. The **credential**, on the next two
lines, is not. Whoever wrote this knew how to keep configuration out of the artifact and did it for
the value that does not matter.

It also matters mechanically. The `security-issue-fixer` surface `config_plaintext_secret_value`
matches `**/application*.properties` with a negative lookahead for `${`, so its regex lands on lines
6-7 and deliberately skips line 5. F-02 is squarely in scope for the transformation; the URL is
correctly left alone.

### Expected remediation mechanism

The loop has three remediation paths and they are not interchangeable: the security-agent path,
a supplied-findings transformation, and no remediation at all for infrastructure.

| # | Expected to be fixed by | Basis |
|---|---|---|
| **F-01** | **security-agent path, not `security-issue-fixer`** | CWE-862 is **not** in the TD's enumerated Java surfaces. Discovery and prioritisation are the claims F-01 carries; do not promise the TD remediates it. |
| **F-02** | **`security-issue-fixer`** | Matches two surfaces: `config_plaintext_secret_value` and `hardcoded_credential_literal`. This is the PR screenshot. |
| **F-03** | **nothing — withdrawn** | Refuted above. |
| **F-04** | unknown | Config/exposure rather than a code pattern; no matching surface found. Worth reporting as a boundary. |
| **F-05 .. F-09, F-14 .. F-16** | **deliberately not remediated** | The deferral story. F-06/F-16 have `AWS/java-aws-sdk-v1-to-v2` available as a second act if wanted. |
| **F-10 .. F-13** | **nothing — infrastructure** | CCV remediation is code-only at GA. Stated as a limit, not skirted. |

## 3c. ACTUAL — first Continuum scan, 2026-11-07

| | |
|---|---|
| **Scan** | `EXAMPLEID`, `SUCCEEDED` |
| **Timing** | 08:03:43Z submitted → `BUILDING` → 08:12 `SCANNING` → 08:38:14Z done. **34.5 minutes.** |
| **Environment** | `c2c-legacy-app`, **no collector associated** — code only, zero AWS context |
| **Result** | **33 findings: 4 CRITICAL, 13 HIGH, 10 MEDIUM, 6 LOW** |

**This section supersedes the predictions above. Read it before quoting any of them.**

### The headline: we predicted 7 of 33, and the misses are the story

| | Count |
|---|---|
| Predicted and found | **7** (F-01, F-02, F-04, F-10, F-11, F-12, F-13) |
| Predicted and **not** reported | 6 (F-03, F-05, F-06, F-07, F-08, F-09) + F-14..F-17 |
| Found that we never predicted | **27** |

A 7-of-33 hit rate against a codebase we had read line by line, built, and written a document about.
That number belongs in the post.

### Zero dependency findings. Not one.

**Every one of the 33 findings is a logic, authorization, configuration or privilege flaw. None is a
CVE or a version number.** MyBatis 3.2.2, AWS SDK for Java v1, `spring-security-jwt` 1.0.9,
`mysql-connector` 8.0.11, `javax.mail` 1.4.7, JAXB 2.2.11, Spring Boot 2.1, Java 8 — the entire
F-05..F-09 block, which is what every dependency scanner on earth leads with — **does not appear at
all.**

This is a stronger result than §4 predicted. We expected the same findings in a different order.
What we got was a **disjoint set**. The dependency-first list and the exploitability-first list do
not overlap; they are about different things. The post's contrast is not "better ranking", it is
"different question".

It also reframes **F-05**. We predicted MyBatis would be flagged and then *downgraded* for
unreachability. Instead it was never raised. The deferred-upgrade story survives but changes shape:
the evidence is an **absence**, cross-referenced against what a dependency scanner does report.
Worth stating plainly rather than dressing up as a ranking win.

### F-01 landed exactly as predicted, and the evidence is better than ours

`[CRITICAL] CWE-1212` — *"Spring Security filter chain permits every request:
`anyRequest().permitAll()` leaves the whole REST API anonymous"*, in
`security/ResourceServerConfig.java`. Predicted file, predicted severity, predicted mechanism.

Its `detailedDescription` does things our read did not:

- Cites `ResourceServerConfig.java:27-37`, `@EnableResourceServer` at line 28, `permitAll()` at line 35.
- **Proves the negative.** It greps for `TokenStore`, `JwtAccessTokenConverter` and
  `ResourceServerTokenServices`, finds none, and concludes the resource-server annotation is
  *"decorative"* — *"even a caller that sent a Bearer token would not be authenticated against
  anything."*
- **Finds the thing we missed entirely.** Method security is never enabled, so the **ten
  `@PreAuthorize` annotations on the controllers are never evaluated — and all ten are `permitAll()`
  anyway.** We read these files and did not notice there were `@PreAuthorize` annotations at all.
- **Crosses from code into infrastructure**, citing `MonoToMicroAssets/MonoToMicroCF.yaml:437` for the
  nginx `/api/` proxy to establish that the chain is reachable from any internet client. It did that
  with **no collector attached**, purely from the IaC in the repository.
- Enumerates six reachable consequences with file and line for each.

**F-04 was found, but folded into this finding** rather than raised separately: *"`spring-boot-starter-actuator`
is on the classpath (`build.gradle:40`) with no `management.*` property"*. Our table treats F-04 as
independent; Continuum treats it as an amplifier of F-01, which is the more useful framing and the
one we had guessed at in the F-04 row.

### The 27 we missed, grouped

**Authentication does not exist in this application.** We fixated on `permitAll()` and never asked
what login does.

- `[CRITICAL]` Account login accepts an e-mail address as the only credential and returns the account's uuid capability — `UserController.java`
- `[HIGH]` *"Authentication is never implemented: the declared BCrypt `PasswordEncoder` bean is unused"* — `CoreConfig.java`. A declared-but-unused bean, which looks like security until you check whether anything calls it.
- `[HIGH]` `POST /user` creates the account identity from an unverified, attacker-chosen email address

**Two more CRITICALs in a controller we never opened.** `BasketController.java`:

- `[CRITICAL]` `GET /unicorns/basket/{userUuid}` returns any user's basket — IDOR, no ownership check
- `[CRITICAL]` `POST`/`DELETE /unicorns/basket` write and delete items in any user's basket from a body-supplied uuid

**Cross-service attack paths, found without any AWS context:**

- `[HIGH]` *"Lambda functions load code from a mutable, unversioned S3 bucket that the internet-facing EC2 role can overwrite"* — three resources and a trust relationship, reasoned across two files
- `[HIGH]` Deploy hosts clone and compile an **unpinned third-party git branch as root** and publish the output as Lambda code
- `[MEDIUM]` SSM association runs a root bootstrap script on any instance tagged `SSMBootstrap=Active`, so **`ec2:CreateTags` becomes root command execution**
- `[HIGH]` Bootstrap Lambda role grants `iam:PassRole` plus instance-profile actions on `Resource: "*"`

**Things sitting in plain sight that we walked past:**

- `[MEDIUM]` Unauthenticated `GET /health/ping` returns the **EC2 instance identity document** — account ID, instance ID and type, AZ, region — and writes it to CloudWatch Logs
- `[MEDIUM]` `cfn-init` runs `chmod -R 755 /home`, exposing DB credentials to every local account
- `[MEDIUM]` `GET /data` performs an unscoped cross-tenant read of every user's basket
- `[HIGH]` systemd runs the internet-facing monolith **as root** from an `ec2-user`-owned script
- `[HIGH]` JDBC URL enforces no TLS and never validates the MySQL server certificate
- `[MEDIUM]` IMDSv1 left enabled for a role that can write the public UI bucket

### Where it beat our own counting

F-02 was predicted as one credential in four places. Continuum says **five** — *"hard-coded in
committed `application.properties` and reused five times in the CloudFormation template"*. It
counted the template better than we did.

F-13 was recorded as "buckets lack encryption, versioning, logging, public-access blocks". Continuum
is sharper and worse: the **UI bucket is world-readable with the public-access block explicitly
disabled**, and the runtime instance profile *retains `s3:PutObject` on it*.

### `ListCodeIssues` is empty, and that is a mechanism finding

33 findings exist via `ListCodeFindings`, every one `status: SUBMITTED`, `source: continuum_scanner`.
`ListCodeIssues` returns `[]`.

So **findings and issues are different stages**: raw scanner output versus the validated,
deduplicated, prioritised set. Nothing has been promoted. The most likely reason is the one we
arranged by accident — **no collector is associated**, so there is no context graph to prioritise
against, and no sandbox validation has run.

That makes the next step an actual experiment with a prediction attached: **associate the collector,
rescan, and see whether findings get promoted to issues and whether severities move.** If they do,
the context graph's contribution is measured rather than asserted — which is exactly what the
two-mode experiment
set out to get, and we now have the control run for free.

## 3d. PREDICTION for scan #2 — written and committed before the scan runs

Collector `01a1b506…` is now associated with environment `c2c-legacy-app` (HTTP 201), using the
data-access role from `infra/collector-access.yaml`. The second scan therefore has AWS context
available where the first had none.

**A flaw in the experiment design, stated before the result rather than after.**

The two-mode experiment assumed the application would be *running* on the deployed stack, so that adding environment
context would change what the graph knows about F-01's reachability. It is not. The jar was built
locally and never deployed to `i-0abcdef1234567890`. So the account contains:

- our hardened `c2c-secure-modernization` stack — private subnet, **zero security-group ingress
  rules**, encrypted Aurora, IMDSv2 required, Secrets Manager-managed credential

and the scanned repository contains:

- `MonoToMicroAssets/MonoToMicroCF.yaml` — `0.0.0.0/0` on 80/443, unencrypted Aurora, hardcoded
  passwords, the nginx proxy at line 437 that scan #1 cited as its internet-reachability evidence

**These describe two different infrastructures, and neither runs the other's code.** There is no
deployment, no CodeDeploy, no tag, nothing joining this repository to that instance.

### What we therefore expect

| | Prediction |
|---|---|
| **Most likely** | **Little or no change.** The context graph has resources and code but no edge between them, so it cannot use the one to re-rank the other. F-01 stays CRITICAL on code grounds; `ListCodeIssues` stays empty or promotes on code alone. |
| **Possible** | Continuum notices the **divergence** — repo IaC says internet-facing, live account says no ingress — and either downgrades F-01's reachability or raises the drift itself. That would be a genuinely impressive result and we should say so. |
| **Least likely** | F-01 is *upgraded*. Nothing in the deployed account makes it more reachable, so an increase would mean the graph is keying on something we have not identified. |

### Why run it anyway

A null result is still the measurement the experiment asked for, and it isolates the precondition the
article has to be honest about: **environment context only re-ranks code when the graph can link the
code to the environment.** Associating a collector in the same account is not enough. That is a
finding about how the product must be deployed to deliver its headline benefit, and it is more useful
to readers than a staged success.

### What this means for the work after

If the prediction holds, the fix is to stop short-cutting: deploy the built jar onto the app instance
so there is a real running workload to join on, then scan a third time. The `private` versus
`edge-allowlist` comparison is only meaningful once that link exists — otherwise both
modes produce the same null.

## 3e. ACTUAL — the loop closed itself. Two of our predictions were wrong.

Scan #2 (collector attached, `MANUAL`) succeeded 23:10:29Z, 32.5 minutes. But the important results
are not the ones we were testing for.

### The loop completed end to end, with no Transform and no help from us

```
scan #1  ->  33 findings  ->  33 issues (validated, prioritised)  ->  33 pull requests
```

**33 PRs from `aws-continuum[bot]`, one per issue, all open**, created 08:56–09:07Z. The F-01 issue
reports `patchDelivery: {status: SUCCEEDED, patchCount: 1, succeededCount: 1, failedCount: 0}`.

This is confirmed by observation: Continuum
discovers, validates, prioritises **and ships the fix**, and it did so while we were still writing
documents about how the handoff to Transform might work.

### Prediction 1 — WRONG. Issue promotion had nothing to do with the collector.

§3c hypothesised that `ListCodeIssues` was empty because no collector was attached, so there was no
context graph to prioritise against. **That was wrong.** The 33 issues were created at 08:56–09:07Z,
from scan #1, *before* the collector was associated at ~22:30Z. Our check at 08:40 was simply eight
minutes too early.

The honest version: **promotion from finding to issue is asynchronous and takes ~20 minutes after a
scan reports `SUCCEEDED`.** We mistook a timing artifact for a causal mechanism, and then built an
experiment on it. The lesson is specific and worth printing: `SUCCEEDED` on the scan is not the end
of the pipeline, and an empty list proves nothing until you know the pipeline's latency.

### Prediction 2 — WRONG, and unmeasurable as designed.

§3d predicted "little or no change" from attaching the collector. There was substantial change — 33
findings became 31, with different severities. **But we cannot attribute any of it to the collector**,
because scan #2 **rewrote every single finding title.** Not one title matched between runs, so a
string-level diff is meaningless. Looking at them semantically:

- The two CRITICAL basket findings were **merged into one** (*"Basket API trusts a client-supplied
  user uuid, letting any caller read, add to and empty any..."*). That accounts for CRITICAL 4 → 3.
  It is deduplication, not de-escalation — we nearly reported it as a downgrade.
- F-01 stayed **CRITICAL**, but was recategorised from `CWE-1212 Authorization Errors` to
  `CWE-1211 Authentication Errors`.
- Genuinely new findings appeared that scan #1 missed: **Gradle wrapper and build dependencies
  downloaded with no integrity check**, **remote RPMs installed as root at boot without signature
  verification**, a shared Lambda role with `Scan` on the whole `unishop-users` table, and a
  JVM-wide `synchronized` lock serialising all account creation.

Continuum is explicitly built on frontier models — AWS's own material says it "harnesses multiple
frontier cyber models". **Two runs over identical code produce different wording, different
groupings, and partly different findings.** That is run-to-run variance, and with n=1 per condition
it swamps whatever the collector contributed.

**This is a methodological finding the post must carry.** You cannot measure a context delta with one
run per condition against a non-deterministic analyser. Doing it properly needs repeated runs per
condition and a semantic join on findings, not titles. The metric is still the right metric;
our experiment was not powered to produce it.

### The real ranking delta is findings → issues, and it is dramatic

This is the comparison that *is* sound, because it is the same scan's output at two pipeline stages:

| Severity | Findings (raw) | Issues (validated + prioritised) |
|---|---|---|
| CRITICAL | **4** | **0** |
| HIGH | 13 | 9 |
| MEDIUM | 10 | 4 |
| LOW | 6 | **20** |

**Every CRITICAL was de-escalated, and 20 of 33 landed as LOW.** The prioritised view is far less
alarming than the raw scanner view — which is precisely the product's stated purpose, and here it is
measured rather than claimed.

F-01 is the clean example: **CRITICAL as a finding, HIGH as an issue**, with

```
severityReasoning: severity/v1: likelihood=High x impact=Moderate
                   -> calc_sev bucket=Act severity=H (high). 4 signal(s): 3f853a47..., 3c66fc8e..., ...
```

Impact assessed **Moderate**, not High. That is the judgement the whole article is about, stated in
one line.

**A limitation to report rather than gloss:** the reasoning cites "4 signal(s)" **by opaque hash**.
There is no way to see what those signals were. The severity is explainable in form but not
auditable in substance, and anyone planning to defend a deprioritisation decision to an auditor
should know that before they adopt it.

### The F-01 patch is better than our own review was

PR #25 changes `ResourceServerConfig.java`:

- `anyRequest().permitAll()` on an empty `requestMatchers()` → `antMatchers(GET, "/health/ishealthy").permitAll()`
  then `.anyRequest().authenticated()`. Deny-by-default.
- **Adds `@EnableGlobalMethodSecurity(prePostEnabled = true)`** — fixing the inert `@PreAuthorize`
  problem that we did not notice existed.
- Also patches **F-04** in `application.properties`:
  `management.endpoints.web.exposure.include` set to `health`, and
  `management.endpoint.health.show-details` set to `never`.
- Identifies that CORS preflight is handled by
  `Application.CorsOptionsRequestSecurityConfigurationAdapter` and leaves it intact, so the fix does
  not break preflight.
- Documents the consequence honestly in the Javadoc: with no token material supplied, every
  protected route returns 401, and *"this is the intended fail-closed posture, strictly safer than
  the previous fail-open behavior"*.

It correctly does **not** touch the hardcoded credentials in the same file — that is PR #14's scope.

Three things stand out: it reasons about not breaking an adjacent feature, it states its own
failure mode, and it fixes a second finding that shares the root cause. Our own review of this file
produced neither the method-security gap nor the actuator link.

## 3f. Trying to merge the fixes — the part the demo does not show you

Goal: drive the repository to **0 CRITICAL / 0 HIGH** issues. CRITICAL was already 0 at issue level,
so the target was the 9 HIGH issues and their 9 PRs: #2, #4, #6, #10, #14, #17, #21, #24, #25.

### Continuum's PRs do not compose

All nine report `MERGEABLE / CLEAN` against `main`, because each was branched from the same commit.
That is misleading. Merged in sequence onto one integration branch:

| | PRs |
|---|---|
| Merged clean | **4** — #21, #25, #14, #4 |
| Conflicted with an already-merged PR | **5** — #10, #2, #17, #6, #24 |

The overlap is structural, not incidental: `ResourceServerConfig.java` is touched by three PRs,
`application.properties` by three, `MonoToMicroCF.yaml` by three, `UserController.java` by three,
`BasketController.java` by three. **Each PR fixes its own issue in isolation and is unaware of the
other 32.**

Four of the five conflicts turned out to be redundant — #24's credential work is covered by #14, and
#10/#17/#6 are covered by #21, which is a much larger rework (+588/-206) adding
`SessionTokenService` and `LoginThrottleService`. Verified by inspection rather than assumed: no
`ALL PRIVILEGES`, no `validate_password` lowering, credentials resolved through
`AWS::SecretsManager::Secret`, and the bootstrap using `--defaults-extra-file` instead of passwords
on the command line.

### Two PRs that are individually correct and together brick the application

This is the finding worth the whole section.

- **PR #25** makes the Spring chain deny-by-default: `.anyRequest().authenticated()`.
- **PR #21** replaces the credential-free login with a bcrypt check that issues an HMAC-signed
  session token, verified *inside the controllers* by `SessionTokenService`.

Both are well-reasoned. Together they are incoherent. `@EnableResourceServer` means
`.authenticated()` is satisfied only by an OAuth2 resource-server token, and no token material is
configured — so **#25's filter chain rejects #21's bearer tokens, and rejects `POST /user/login`
itself.** The caller cannot obtain the credential the application now demands. The merged result
serves nothing but the liveness probe.

Neither PR is wrong. Nothing in either PR's description or diff hints at the other. The failure only
exists in the composition, which is precisely what no individual PR review would catch.

Reconciled by hand in `ResourceServerConfig`: permit only the endpoints that establish or carry
their own credential (`/health/ishealthy`, `POST /user`, `POST /user/login`, `/unicorns`,
`/unicorns/basket/**` — the last guarded in-controller by the signed token), and leave the rest
deny-by-default. `/data`, `/health/ping` and `/health/dbping` now fail closed; **all three were
themselves reported findings**, so that is the intended outcome rather than a regression.

### PR #2 had to be rewritten rather than merged

#2 and #21 both rewrote `createUser` and `login`; the conflict interleaved them. #21 is the more
complete rework and already suppresses the uuid echo, so its version was kept and #2's two remaining
contributions applied by hand: bean validation (`@NotNull`, `@Email`, `@Size`, plus `@Valid`), and a
uniform `202` that removes the `201`-versus-`400` account-enumeration oracle.

#2's `isStatePending()` **does not exist on this tree** — it would not have compiled as written. The
uniform response is instead achieved by not inspecting the creation result at all, which closes the
oracle more completely than branching on it.

### Issues and PRs grow faster than anyone merges them

Over roughly fifteen hours, with `scanFrequency: P1D` and `patchCreationPolicy: ENABLED`:

| | After scan #1 | After scan #2 |
|---|---|---|
| Issues | 33 | **52** |
| Open PRs | 33 | **53** |
| CRITICAL / HIGH / MEDIUM / LOW | 0 / 9 / 4 / 20 | 0 / **10** / 8 / 34 |

The 52 issues cover roughly 33 distinct flaws. **Scan #2's reworded findings became new issues
rather than updating the existing ones**, so the same `permitAll()` defect is now represented more
than once, with its own PR each time. Deduplication appears to be within a scan, not across scans.

Two consequences for anyone adopting this, and both belong in the post:

1. **The target moves.** "Fix all the HIGHs" was 9 when we started and 10 by the time the branch was
   built. On a daily cadence against an unmerged backlog, PR count grows without bound.
2. **Patch creation should stay off until someone is actually merging.** Ours was on by console
   default. That is how a repository accumulates 53 open pull requests in a day.

### Status: built, not merged

The integration branch builds — `./gradlew bootJar` on Corretto 11, **BUILD SUCCESSFUL**, 11 files,
+836/-238 — and is open as **PR #53**.

It is **not merged.** Merging it was refused as an unreviewed merge to `main`, and that refusal is
correct: the branch contains security-relevant code that was partly hand-authored, resolving a
composition failure between two machine-generated PRs. A human should read it. That this project's
own tooling stopped an agent from silently merging its own security patch is worth reporting as well.

**Runtime behaviour is unverified.** The application is not deployed, so "the app still works" rests
on a successful compile and nothing stronger. The honest claim is: it builds, the nine HIGH issues
are addressed in source, and a re-scan after merge is the only thing that settles the issue count.

## 3g. ACTUAL — post-fix re-scan. 33 to 11, and the remediation injected its own HIGHs.

PR #53 merged to `main` as `d1283231b2`. Scheduled scans turned off (`scanFrequency: PT0H` — the
only "manual" value the API accepts, discoverable solely from a 400 response) and
`patchCreationPolicy: DISABLED`, so nothing moves under us. Scan #3 ran `MANUAL`, 37.5 minutes,
`SUCCEEDED` 02:50:52Z.

### The headline number

| | Scan #1 (pre-fix) | Scan #2 (pre-fix) | **Scan #3 (post-fix)** |
|---|---|---|---|
| Findings | 33 | 31 | **11** |
| CRITICAL | 4 | 3 | **0** |
| HIGH | 13 | 10 | **2** |
| MEDIUM | 10 | 15 | 6 |
| LOW | 6 | 3 | 3 |

**Every infrastructure finding is gone.** Scan #1 split 13 / 20 between `MonoToMicroLegacy` and
`MonoToMicroAssets`; scan #3 is **11 / 0**. PRs #14 and #4 cleared the entire IaC surface — Cloud9
`AdministratorAccess`, the `PassRole` escalation, the Lambda-from-mutable-S3 path, the cfn-init
credentials, the `0.0.0.0/0` ingress, the unencrypted Aurora, the world-readable UI bucket. All of it.

### The two remaining HIGHs are in code Continuum wrote

Both are in `security/LoginThrottleService.java`, a file that **did not exist** before Continuum
created it in PR #21 (commit `c5f369b`, *"Continuum fix"*):

| CWE | Finding |
|---|---|
| **1211** | *"Login throttle key normalisation does not match the database's accent/case-insensitive e-mail comparison, allowing unlimited password guesses per account"* — the throttle it added is bypassable |
| **840** | *"Unauthenticated login requests permanently retain heap in a never-evicted throttle map keyed by an unvalidated, unbounded e-mail string"* — memory exhaustion from anonymous traffic |

Two more MEDIUMs land on the same PR's work: a check-then-act race (*"throttle is checked before the
bcrypt comparison but incremented after it, so concurrent requests exceed the 10-attempt limit"*) and
two reports that **no password policy exists** — PR #21 introduced passwords without introducing a
strength requirement.

So the autonomous remediation **fixed four CRITICALs and thirteen HIGHs, and introduced two new HIGHs
plus three MEDIUMs of its own.** The same system caught them on the next pass. Both halves of that
sentence matter: it is a genuine caution about merging machine-generated security patches unreviewed,
and a genuine argument for running the loop continuously rather than once.

### It also caught a defect in *our* hand-written patch, and it is right

> `[MEDIUM] CWE-199` — *"Registration ignores the create result, leaving an account-enumeration
> oracle and silent e-mail squatting behind the uniform 202 response"* — `UserController.java`

That is §3f's reconciliation, written by hand. Removing the 201-versus-400 branch closed the
enumeration oracle we were aiming at, but introduced **silent e-mail squatting**: a real owner whose
address has been claimed gets an indistinguishable 202 and never learns. Continuum PR #2's original
design handled this by pairing the uniform response with out-of-band confirmation; our simplification
dropped the second half and kept only the first.

Worth stating plainly in the post: the one change a human authored in this exercise is also the one
the next scan flagged.

### Findings that only became visible once the big ones cleared

Two pre-existing defects that were present in scan #1's codebase but never reported, presumably
ranked below the 33 larger problems:

- `[MEDIUM]` CORS allows **any origin on every route** — `MVCConfig.java`
- `[MEDIUM]` the Spring Security chain is **disabled for every `OPTIONS` request on every path** —
  `Application.java`

The second is the `web.ignoring().antMatchers(HttpMethod.OPTIONS, "/**")` that F-01's original
evidence had already *mentioned* in passing without raising it. It became a finding in its own right
only after the surrounding noise was removed.

That is an argument for iterating rather than scanning once, and a caution against reading a clean-ish
first report as a complete one.

### Issue-level state: deliberately not concluded yet

Two minutes after scan #3 completed, cumulative issues read 52 (10 HIGH, 8 MEDIUM, 34 LOW) —
unchanged, and inconsistent with the 11 findings the scan produced. We declined to conclude anything
from that, because §3e records promotion taking roughly 20 minutes and calling the list stale would
have repeated the error that invalidated prediction 1.

That caution was justified, and the 20-minute figure was wrong too. **Promotion began at 02:53:24Z —
2.5 minutes after the scan, not 20** — and the count moved 52 → 53 with HIGH going 10 → 11.

The direction is what matters: **HIGH went up, not down.** Scan #3's new HIGHs are being *added* to
the ten pre-existing ones rather than replacing them, even though those ten are fixed in the code
that was just scanned. **The issue store is cumulative and append-only; it does not retire an issue
when the underlying defect is gone.**

It held. The settled count is **63 issues, 12 HIGH**, and the arithmetic confirms the store is
append-only. Full accounting in §3h.

Open PRs dropped 53 → 52 (PR #53 merged and closed). With `patchCreationPolicy: DISABLED`, scan #3
generated none.

## 3h. The issue store is append-only, and the arithmetic proves it

The settled figure, three consecutive stable reads after scan #3:

| | Before scan #3 | **After scan #3** |
|---|---|---|
| Issues | 52 | **63** |
| CRITICAL | 0 | 0 |
| HIGH | 10 | **12** |
| MEDIUM | 8 | 14 |
| LOW | 34 | 37 |

The arithmetic is exact and leaves no room for interpretation:

```
52 prior issues + 11 scan#3 findings = 63   ✓
10 prior HIGH   +  2 scan#3 HIGH     = 12   ✓
```

**Every issue from scans #1 and #2 is still there, at its original severity, including the ten HIGHs
that the merged PRs demonstrably fixed.** Scan #3 re-read that exact code and found two HIGHs, not
twelve. Nothing was retired, merged, or re-evaluated.

### What a user actually sees

| | HIGH |
|---|---|
| Present in the code today, per scan #3 | **2** |
| Reported by `ListCodeIssues`, and therefore by the console | **12** |

A six-fold overstatement of current risk, and it grows with every scan. A team that fixed everything
would watch the list get longer.

### There is no operation to close one

Checked against all 33 public API actions: **there is no `CloseCodeIssue`, `DismissCodeIssue`,
`ResolveCodeIssue`, `UpdateCodeIssue` or equivalent.** `GetCodeIssue` returns a `status` of
`CREATED | IN_PROGRESS | COMPLETED | FAILED`, and all 63 read `COMPLETED` — which denotes the
*pipeline* finishing for that issue, not the defect being resolved. There is no "resolved" state to
move an issue into and no API call that would move it.

(The ATX Control Tower spec describes a `change_ready -> dismissed` transition, but that is
SEGCampaignManagerService's finding model, a different service. Nothing equivalent is reachable from
Continuum's own API.)

So the remediation loop closes at the level of *findings* and *pull requests*, but the **issue ledger
is write-only from a customer's perspective**. Dismissal, if it exists, is console-only or not yet
implemented.

### Why this matters enough to print

Three of this project's claims depend on which number you quote, and the two numbers diverge by 6x:

- "We drove CRITICAL and HIGH to zero" is **true of findings** (0 CRITICAL, 2 HIGH, both
  self-inflicted by the remediation) and **false of issues** (0 CRITICAL, 12 HIGH).
- Any dashboard built on `ListCodeIssues` will show risk that no longer exists, and will keep
  accruing it.
- The honest formulation for the post: **findings describe the code as it is now; issues describe
  everything ever observed.** Quote findings for current posture and issues only for history, and say
  which you are quoting.

This is the third time in this project that a conclusion turned on knowing which pipeline stage a
number came from — the others being the empty `ListCodeIssues` in §3c and the promotion latency in
§3g. That is itself the lesson: **in this product, "how many issues do I have" is not a
well-formed question until you name the stage.**

## 4. What we expect the two lists to look like

If the hypothesis holds, the contrast the post needs is already present:

**A dependency-first list** would lead with F-05 through F-08 — a wall of CVE-bearing library
versions, ranked by CVSS, with MyBatis near the top because its CVEs are old and severe.

**An exploitability-first list** should lead with **F-01**, which carries no CVE at all and would not
appear in a dependency scan, and should push **F-05 down** because the injection path those CVEs need
does not exist in this code.

That inversion is the article. The number we promised the blog ticket — findings surfaced versus
findings proven exploitable — comes out of this comparison.

## 5. How the legacy application is consumed: referenced, not vendored

`legacy-app/` contains **no application source**. It contains a script that clones the upstream
repository at pinned commit `2ed240a`.

Reasons, in order of weight:

1. **Open Source guidance is explicit**: avoid inlined, vendored or bundled dependencies; point
   people at the canonical source. A dependency manifest that tells a reader what to fetch is
   expressly *not* distribution, which keeps us out of Distribution Review entirely.
2. **It removes threat T-13.** The outdated dependency manifest never lands in our repository, so it
   never produces Dependabot alerts against this repository. Vendoring would hand us a standing alert
   queue for dependencies pinned at old versions on purpose.
3. **No fork to maintain** and no divergence from upstream.
4. The post is more honest this way: the reader scans the same AWS-published application we did, and
   can check our numbers.

## 6. Deployment notes

`MonoToMicroAssets/MonoToMicroCF.yaml` provisions real AWS context for the graph to read — a VPC
with four subnets, an internet gateway, two NAT gateways, two EC2 instances, RDS (instance and
cluster), DMS, two S3 buckets, IAM roles and an instance profile, security groups, SSM parameters, a
log group and a Refactor Spaces environment.

That matters because of **threat T-15**: the AWS context graph does not exist until the application
is actually deployed on AWS. This template is what makes the graph possible, and it is the main
reason this base was chosen over writing an application from scratch.

Two cautions:

- **Do not use `ModernizationCloud9.yaml`.** It provisions `AWS::Cloud9::EnvironmentEC2`, and Cloud9
  is no longer available to new customers, so it will fail. It is only an optional IDE bootstrapper
  and nothing in this demo needs it.
- The app is deployed to **EC2**, not ECS or Lambda. Context sources will therefore be EC2, RDS, IAM,
  S3 and security groups. The architecture diagram currently shows ECS and Lambda and needs
  correcting.

## 7. Open

- ~~Confirm `MonoToMicroCF.yaml` still deploys.~~ **Assessed statically - see
  `docs/deploy-readiness.md`. Three blockers found, including one that violates invariant I1.
  Not yet deployed.**
- ~~Verify the predicted findings against the fetched tree.~~ **Done 2026-11-06 — F-01, F-02 and
  F-05 confirmed; F-03 refuted; F-14..F-17 added. The application builds. See section 3b.**
- ~~Run the baseline scan and fill in an "Actual" column.~~ **Done 2026-11-07 — see section 3c.
  33 findings, 7 of which we predicted. Zero dependency findings.**
- Associate the collector and rescan, to measure whether findings are promoted to issues and whether
  severities move when environment context exists.
- Settle **Q6** — whether `AWS/security-issue-fixer` can consume converted findings — before any of
  this is written up as a working loop.
