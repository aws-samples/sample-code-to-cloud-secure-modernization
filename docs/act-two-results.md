# Act two — measured results

| | |
|---|---|
| **Dates** | 2026-11-08 (local runs) and 2026-11-11 (independent cloud run, §6c) |
| **Tree** | The upstream application at `2ed240a` with act one's merged fixes applied — reproducible from public inputs, see §9 |
| **Paths taken** | Leg 1: AWS's own OpenRewrite recipe, `software.amazon.awssdk:v2-migration`. Leg 2: `atx custom def exec -n AWS/spring-boot-version-upgrade` |
| **Predictions** | Written before any job ran; scored in §7 |

> **Two units, used carefully throughout.**
> *Advisory matches* are what grype reports: one row per vulnerable package version per advisory.
> For these Maven dependencies grype reports **GitHub Security Advisory (GHSA)** identifiers, not
> CVE identifiers, so "247" below is 247 advisory matches. Every one aliases at least one CVE; they
> cover **241 distinct CVEs**. Earlier drafts of this study said "247 CVEs". That was wrong, and a
> reader re-checking with a different scanner would have got a different number and been right.
>
> *Jar sizes* are given in MiB (2^20 bytes) with the byte count alongside. 284,200,444 bytes is
> 271.0 MiB and 284.2 MB; quoting it as "271 MB", as earlier drafts did, mixes the two.

---

## 1. Two execution paths, and why this study used the CLI

AWS Transform custom runs a transformation definition against code in one of two ways:

- **The `atx` CLI** — `atx custom def exec -n <definition> -p <path>` runs against a local working
  copy, on whatever machine runs the command. That machine can be a laptop or a CI runner.
- **Continuous modernization** — `atx ct …`, or the AWS Transform web application. You connect a
  source, run an analysis, and create a remediation that runs a matched transformation. The user
  guide is explicit that AWS-managed compute covers analyses only: *"This mode runs analyses only.
  In this mode, you can't run remediations or use local sources."* A remediation runs on compute you
  provision in your own account (Amazon EC2 or AWS Batch), cloning with a source token you store
  in AWS Secrets Manager.
  ([Working with continuous modernization](https://docs.aws.amazon.com/transform/latest/userguide/ct-working-with.html))

This study used the CLI, for two reasons. It needs no source token and no provisioned compute, and
it measures exactly the tree you point it at, which is what a before-and-after comparison needs.

For leg 1 a second option existed and was run first: AWS's own OpenRewrite migration recipe, which
is Apache-2.0 and needs no AWS account at all. It establishes the baseline numbers that both legs
are measured against, and a reader can reproduce it for free.

## 2. The finding that made this tractable

AWS SDK v1 appears in **exactly two files**:

- `MonoToMicroLegacy/build.gradle` — four declarations at `1.11.567`
- `.../rest/controller/HealthController.java` — two imports, one method, calling
  `EC2MetadataUtils.getInstanceInfo()`

So the 271.0 MiB artifact and its 175 v1 jars came from declaring `com.amazonaws:aws-java-sdk` —
the uber-jar containing **every AWS service client** — plus `aws-java-sdk-osgi`, a repackaging of
the same, in an application whose entire AWS surface is reading instance metadata.

**F-16 in `findings-baseline.md` recorded the size. It never found the cause.** The cause is one
dependency line.

## 3. What the automated recipe did, and did not, do

`./gradlew rewriteDryRun` with `software.amazon.awssdk.v2migration.AwsSdkJavaV1ToV2` produced a
**16-line patch touching one file**:

| Declaration | Recipe outcome |
|---|---|
| `aws-java-sdk-core` | → `software.amazon.awssdk:aws-core:2.46.5` |
| `aws-java-sdk-s3` | → `software.amazon.awssdk:s3:2.46.5` |
| **`aws-java-sdk`** (uber-jar) | **not mapped** |
| **`aws-java-sdk-osgi`** | **not mapped** |
| `HealthController.java` | **not touched** |

The recipe handled the mechanical half — two coordinate rewrites — and left both the judgement call
and the code. That is the correct division of labour, not a defect: *"you have declared every AWS
service in order to read instance metadata"* is a design decision, and a coordinate-mapping recipe
has no basis to make it. AWS documents `EC2MetadataUtils` as unsupported by the tool.

Three changes were therefore made by hand, each recorded in the diff with its reasoning
(`patches/act-two-sdk-migration.patch`):

1. Removed the uber-jar and the OSGi repackaging.
2. Added `software.amazon.awssdk:imds` + `apache-client`, and ported `HealthController` to
   `Ec2MetadataClient`, parsing the instance-identity document. **Behaviour change, deliberate:** the
   v2 IMDS client is IMDSv2-only with no v1 fallback, so this now fails where IMDSv1 is the only
   option. That is the safer direction and matches the hardened `MetadataOptions` in `infra/`.
3. Declared `joda-time` — see below.

## 4. The build broke, and the reason is the best finding here

Removing the uber-jar broke compilation:

```
CoreModel.java:23: error: package org.joda.time does not exist
DateTimeTypeHandler.java:24: error: package org.joda.time does not exist
```

`org.joda.time` is imported directly by application code. It was **never declared**. In fact it was
commented out in `build.gradle`:

```gradle
    //added joda time
    //compile 'joda-time:joda-time:2.3'
```

The build kept working because `com.amazonaws:aws-java-sdk` pulled `joda-time:2.8.1 -> 2.10.2`
transitively. So the application compiled against an **undeclared dependency at a version chosen by
the AWS SDK**, and the declaration had been removed at some point while the build still passed.

No scanner and no recipe found this. **Only a build did.** It is the clearest argument for the
build-command step (`-c`) being mandatory rather than optional in any automated migration, and for
treating "the recipe ran clean" as meaningless without a compile.

Fixed by declaring `joda-time:joda-time:2.10.2` — the version it was actually resolving to — so
behaviour is unchanged.

The cloud run in §6c was deliberately given the tree *without* this fix, to see whether the agent
would find it. It did.

## 5. The numbers

Measured identically before and after, on the same machine, Corretto 11, `./gradlew bootJar`.
grype 0.121.0, database v6.1.10 built 2026-11-08T06:19:57Z.

| Metric | Before | After leg 1 | Change |
|---|---|---|---|
| Fat jar | **271.0 MiB** (284,200,444 bytes) | **47.0 MiB** (49,279,767 bytes) | **−82.7%** |
| Bundled libraries | 263 | 124 | **−139** |
| `aws-java-sdk` (v1) jars | 175 | **0** | −175 |
| **Advisory matches** | **247** | **257** | **+10** |
| — Critical | 35 | 35 | 0 |
| — High | 116 | 119 | +3 |
| — Medium | 84 | 91 | +7 |
| — Low | 12 | 12 | 0 |

`findings-baseline.md` F-16 originally said 264 bundled libraries. The measured number is **263**;
the earlier count included the `BOOT-INF/lib/` directory entry itself.

## 6. Removing 83% of the artifact did not improve security. It made it marginally worse.

This is the result worth the whole exercise, and it is fully attributable:

**Matches removed (4):** `aws-java-sdk-s3 1.11.567` (2), `jackson-dataformat-cbor 2.9.9` (1),
`ion-java 1.0.2` (1).

**Matches added (14):** `netty-codec-http2 4.1.36.Final` (11), `httpclient5 5.6.1` (1),
`httpcore5 5.4.2` (1), `httpcore5-h2 5.4` (1).

**Untouched by leg 1:** `jackson-databind 2.9.9` (59), `tomcat-embed-core 9.0.21` (51),
`netty-codec-http 4.1.36.Final` (23), `spring-webmvc 5.1.8.RELEASE` (13), `snakeyaml 1.23` (8),
`spring-expression 5.1.8.RELEASE` (8).

Every serious match is in the Spring Boot 2.1 stack. The AWS SDK was never where the risk was. So
**jar size and dependency count are not security metrics**, and a migration can be a large, genuine
modernization win and a security non-event at the same time.

### And the mechanism behind the +10

AWS SDK v2 2.46.5 **asks for netty `4.1.135.Final`**. Spring Boot's `io.spring.dependency-management`
plugin, resolving against the Boot 2.1 BOM, **silently forces it down to `4.1.36.Final`** — a 2019
release. From the resolved tree:

```
io.netty:netty-codec-http2:4.1.135.Final -> 4.1.36.Final
io.netty:netty-codec-http:4.1.135.Final  -> 4.1.36.Final
io.netty:netty-common:4.1.135.Final      -> 4.1.36.Final
```

Those arrows are a ~100-minor-version downgrade, applied without warning, and they are where 11 of
the 14 new matches come from.

**You cannot modernize the SDK in isolation.** The stale framework BOM constrains the new SDK's own
transitive closure and lands it on an old netty. The SDK upgrade and the framework upgrade are
coupled, and doing the first alone produces a measurably worse posture than doing neither.

## 6a. Leg 2 — the framework upgrade, run through AWS Transform

`atx` 3.22.1 was installed from its public installer (`transform-cli.awsstatic.com`, checksum
verified, no root access needed) and authenticated with ordinary AWS credentials. Two AWS-managed
transformation definitions were relevant: `AWS/java-aws-sdk-v1-to-v2`, and a dedicated
`AWS/spring-boot-version-upgrade` (dated 2026-06-25 in the catalog). The general
`AWS/java-version-upgrade` was dated 2025-11-11; the Spring Boot definition was the better fit.

### What was run

```bash
ATX_SHELL_TIMEOUT=2700 atx custom def exec \
  -n AWS/spring-boot-version-upgrade \
  -p ./MonoToMicroLegacy -c "./gradlew bootJar" -x -t -d
```

`-x` is non-interactive, `-t` trusts the agent's tool calls (required with `-x`), and `-d` stops the
run from contributing lessons to the definition, so it does not change what the next reader gets.

### What it did

Spring Boot **2.1.6 → 4.1.2**, Java **8 → 21**, Gradle **7.4 → 8.14.5**. From its own commit message:
*"starter renames, dead OAuth2 stack → spring-boot-starter-security-oauth2-resource-server, Spring
Security 7 SecurityFilterChain DSL, Jackson 3, jakarta namespace, mybatis-spring 4.1.0,
mysql-connector-j."* The result is `patches/act-two-framework-migration.patch`.

It produced a `migration-results.yaml` (`act-two-migration-results.yaml` here) reporting
`compilation: PASS`, and three `manual_review_needed` entries — including *"No test sources exist in
the project, so there is no automated regression gate for this migration"*, which is the right thing
to say.

**This went further than planned.** §8 records the expectation that Boot 3 was out of reach because
`spring-cloud-starter-oauth2` and `spring-security-jwt` are discontinued with no Spring Security 6
equivalent. That was right about the obstacle and wrong about the outcome: Transform replaced the
discontinued stack with the resource-server starter and went to Boot 4.

### The numbers

| | size | libs | advisory matches | Critical | High | Medium | Low |
|---|---|---|---|---|---|---|---|
| baseline — Boot 2.1, SDK v1 | 271.0 MiB | 263 | **247** | 35 | 116 | 84 | 12 |
| leg 1 — + SDK v2 | 47.0 MiB | 124 | **257** | 35 | 119 | 91 | 12 |
| **leg 2 — + Boot 4, Java 21** | 52 MiB | 127 | **0** | **0** | **0** | **0** | **0** |

Same grype version and database as §5. The leg-2 byte count was not retained, so its size is
rounded.

**247 advisory matches, covering 241 CVEs, to zero.** Checked against version evidence rather than
trusting the scan: each of the baseline's largest contributors is now current — `jackson-databind`
2.9.9 → **3.1.7**, `tomcat-embed-core` 9.0.21 → **11.0.27**, `netty-codec-http` 4.1.36.Final →
**4.2.19.Final**, `spring-webmvc` 5.1.8 → **7.0.10**, `snakeyaml` 1.23 → **2.6**. The build was
reproduced independently on Corretto 21.

### §6's coupling hypothesis is confirmed

§6 predicted that Boot 2.1's BOM was forcing SDK v2's netty down to the 2019 release, and that the two
legs were therefore coupled. **Netty went 4.1.36.Final → 4.2.19.Final.** The constraint lifted
exactly where predicted.

So the two legs read very differently in isolation and only make sense together:

- **SDK leg alone:** −82.7% size, **+10 matches.** A large modernization win and a slight regression.
- **Framework leg:** **−247 matches, to zero.** All of the security value.
- **Together:** −80.8% size, 247 → 0.

Anyone who ran only the SDK migration and measured advisories would conclude modernization made
things worse. They would be reading a real number and drawing a false conclusion.

### Act one's authorization posture survived a three-major-version jump

Worth checking rather than assuming, because Spring Security 7 forced `ResourceServerConfig` to be
rewritten wholesale — and that file is act one's entire subject.

Preserved: `.anyRequest().authenticated()` and the exact six-matcher permit list from the act-one
merge (`findings-baseline.md` §3f). Migrated: `WebSecurityConfigurerAdapter` → a
`SecurityFilterChain` bean; `@EnableGlobalMethodSecurity(prePostEnabled = true)` →
`@EnableMethodSecurity`. **Added**, which the act-one version did not have:
`SessionCreationPolicy.STATELESS`, a `BearerTokenAuthenticationEntryPoint`, and a conditional
`JwtDecoder` via `ObjectProvider` so the chain degrades rather than failing to start when no token
material is configured.

The ten `@PreAuthorize("permitAll()")` annotations are still present and still inert: the filter
chain is the real gate. Unchanged, not worsened.

### Two caveats

**A wrapper timeout killed the first run, not the tool.** `timeout 3300` fired at 55 minutes while
the agent was in post-migration verification; it had already committed its work. `atx` has
`--limit <minutes>`, which exits with code 2 and is **resumable**. That is what should be used, and
the workflow in `infra/github-actions/` does.

**Compilation is the only gate.** The project has no test sources, as Transform itself reported. Its
commit message claims *"application starts and endpoint authorization verified"*; that was not
independently confirmed here. The build passing on Corretto 21 is verified; runtime behaviour is not.

## 6b. Where this ran

§5 and §6a ran on a laptop. §6c ran the same two legs on GitHub's hosted runners, using the
workflow in `infra/github-actions/` and short-lived credentials from GitHub's OIDC provider
(`infra/github-oidc-role.yaml`), so no long-lived AWS key is created or stored.

The numbers in this document come from CLI runs. A screenshot of the AWS Transform web application
would show a different kind of run — a continuous-modernization analysis or remediation — and would
not be evidence for these figures.

## 6c. Independent cloud run, 2026-11-11

Both legs, run by `AWS/java-aws-sdk-v1-to-v2` then `AWS/spring-boot-version-upgrade`, on a fresh
GitHub-hosted runner against the act-one tree — **without** the hand fixes from §3 and §4. The raw
measurements are in `evidence/act-two/cloud-2026-11-11/`.

| | baseline | after both legs |
|---|---|---|
| fat jar | **284,200,444 bytes** (271.0 MiB) | 50,095,135 bytes (47.8 MiB) |
| bundled libraries | 263 | 118 |
| `aws-java-sdk` (v1) jars | 175 | 0 |
| advisory matches | 294 (Critical 49, High 136, Medium 95, Low 14) | 1 (Medium) |
| distinct CVEs those matches cover | **241** | 1 |

grype 0.121.0, database v6.1.10 built **2026-11-10T06:21:20Z** — two days newer than §5's.

What this run establishes:

- **The baseline byte count is identical to the laptop run's, to the byte.** Size, library count and
  v1 jar count are deterministic and a reader can check them.
- **The advisory-match count moved from 247 to 294 on the same jar, while the distinct-CVE set stayed
  at 241.** The newer database lists more affected package versions per CVE. Match counts are only
  comparable within one database build; that is why every count here names its database.
- **The agent found the undeclared `joda-time` dependency on its own**, from the build output, and
  declared it (`joda-time:2.12.7`). §4 is the reason this was left unfixed in the input.
- **The authorization posture was preserved again**: the six-matcher permit list and the
  terminating `anyRequest().authenticated()`.
- **The one remaining match** is `ognl` 3.4.2 (GHSA-crwc-vw2r-qr6m, aliasing CVE-2026-113730,
  Medium). The laptop run's leg 2 reported zero on the older database; this run used a newer
  database and resolved 118 rather than 127 libraries, so the difference is not attributed to
  either cause here.

Two things this run did differently, and they matter for reading it:

- **Leg 1 overreached.** The SDK definition also moved the toolchain to Java 21 and Spring Boot
  3.4.1 in the same run, so in the cloud run the two legs are not cleanly separable. The coupling
  result in §6 rests on the laptop runs, where they were.
- **The agent's own verification records a runtime startup failure**, which it attributes to a
  pre-existing MyBatis type-handler defect. That is not independently confirmed. As in §6a, the only
  automated gate is compilation.

## 7. Scoring the predictions

| | Prediction | Outcome |
|---|---|---|
| **P1** | Zero overlap with Continuum's 33 findings | **Held.** The migration touched `build.gradle` and `HealthController.java`. `HealthController` was the subject of one Continuum MEDIUM — the `/health/ping` identity-document exposure — but the migration changed *how* it reads metadata, not whether it exposes it. No finding was fixed or affected. |
| **P2** | `java-version-upgrade` will upgrade MyBatis | **Held in substance.** The framework leg upgraded `mybatis-spring` to 4.1.0 — not because MyBatis was exploitable (Continuum never raised it) but because it was old. The transformation was `spring-boot-version-upgrade`, so the mechanism differed from the prediction. |
| **P3** | The build will not survive the first run untouched | **Held, for a better reason than predicted.** The predicted cause was the Java 8 → 17 jump. The actual cause was the undeclared `joda-time` surfacing when the uber-jar was removed. |
| **P4** | The jar shrinks substantially | **Held.** 271.0 MiB → 47.0 MiB, −82.7%. |
| **P5** | Transform will not touch the two outstanding HIGH findings | **Held.** `LoginThrottleService.java` was not modified. |

Four of five held outright; P2 held in substance by a different mechanism.

## 8. A correction to the plan, accepted before running the framework leg

The plan targeted Java 8 → 17 with Spring Boot 2.1 → current, and judged that not buildable as one
step:

- `spring-cloud-starter-oauth2:2.0.1.RELEASE` and `spring-security-jwt:1.0.9.RELEASE` are
  discontinued with **no Spring Security 6 equivalent**.
- Spring Boot 2.1 / Spring Framework 5.1 **will not run on JDK 17 at all.**

The revised target was **Spring Boot 2.7 + Java 17 + SDK v2**. As §6a records, the transformation
went further than that. Given §6, the framework leg turned out to be the more important half: it is
where every serious match lives, and it is what lifts the netty downgrade.

## 9. Reproducing this

Everything here reproduces from public inputs. `legacy-app/fetch.sh` clones the upstream at
`2ed240a`; three patches in `docs/patches/` then rebuild each tree measured above, in order:

```bash
bash legacy-app/fetch.sh                       # -> legacy-app/upstream at 2ed240a
cd legacy-app/upstream

git apply ../../docs/patches/act-one-merged-fixes.patch       # act one's merged fixes
# measure the baseline here

git apply ../../docs/patches/act-two-sdk-migration.patch      # leg 1
# measure here

git apply ../../docs/patches/act-two-framework-migration.patch  # leg 2
# measure here
```

One line of `act-one-merged-fixes.patch` differs from the merged commit. The dummy bcrypt
constant in `UserServiceImpl` is written as two string literals on the same line, so that secret
scanners do not flag a public example hash. `javac` joins them into one constant, and because the
line count is unchanged, all 57 compiled classes are byte-identical to those compiled from the
original line (JDK 11, checked 2026-11-15).

To re-run leg 1 yourself instead of applying its patch, use AWS's recipe with the pinned plugin in
`scripts/openrewrite-init.gradle`:

```bash
cd MonoToMicroLegacy
./gradlew rewriteDryRun --init-script ../../../scripts/openrewrite-init.gradle \
  -Drewrite.activeRecipes=software.amazon.awssdk.v2migration.AwsSdkJavaV1ToV2
```

then make the three changes in §3. To re-run leg 2, run the `atx` command in §6a, or the workflow in
`infra/github-actions/` (its header lists the one repository setting it needs).

Measure every tree the same way:

```bash
./gradlew bootJar
JAR=$(ls build/libs/*.jar | grep -v plain)
wc -c < "$JAR"
unzip -l "$JAR" | grep -cE 'BOOT-INF/lib/.+\.jar$'           # anchor on .jar: excludes the directory entry
unzip -l "$JAR" | grep -cE 'BOOT-INF/lib/aws-java-sdk.*\.jar$'
grype "file:$PWD/$JAR" -o json > scan.json                   # the file: scheme is required
grype db status                                              # record the database this used
```

`openrewrite-init.gradle` pins `org.openrewrite:plugin:7.15.0` — the version AWS's own migration
tests pin. Later plugin releases are not what AWS validates against.

Jar size, library count, v1 jar count and the dependency tree are deterministic. The advisory-match
count is not: it changes with the vulnerability database, as §6c shows. Restate the grype database
build date with any figure you re-derive.
