# Threat model: measuring AWS Continuum and AWS Transform on a legacy AWS sample application

| | |
|---|---|
| **Scope** | This repository as published, and what a reader deploys and runs from it |
| **Method** | Shostack's four questions; STRIDE per element; OWASP Top 10 (2021), OWASP Top 10 CI/CD Security Risks and OWASP Top 10 for LLM Applications (2025) as cross-checks |
| **Revision** | Written against the tree in which it is published. Every `path:line` citation is to a file in this repository |
| **Status** | Author's model, not independently reviewed. Section 4.5 lists what that leaves unverified |

The four questions structure the document:

1. **What are we working on?** Section 1.
2. **What can go wrong?** Section 2.
3. **What are we going to do about it?** Section 3.
4. **Did we do a good job?** Section 4.

---

## 0. How to read this

### 0.1 Why this threat model is unusual

Most threat models protect a system from attack. This repository deploys an application that
**already has known, exploitable issues** — that is the point of it: it measures what two AWS
services report about that application and what they do to fix it. So the application under test
is treated as **hostile code running inside a trust boundary**, and the threat model protects
everything *around* it: the reader's AWS account, the reader's source repository and CI, third
parties, and the integrity of what the repository publishes.

The issues in the application itself are the subject of the study, not defects of this repository.
They are inventoried in `docs/findings-baseline.md` and accepted as T-12. Every other threat here is
about this repository's own infrastructure, scripts, workflow and published content.

### 0.2 How threats are rated

Each threat gets two ratings on the impact × likelihood matrix below: **inherent** (with no
control) and **residual** (with the controls cited). Each also gets a **mitigation completeness
level**:

| Level | Meaning |
|---|---|
| 1 Complete | The control addresses the root cause, has a defence-in-depth layer, and is tested |
| 2 Adequate | The primary control is in place and tested; minor depth gaps |
| 3 Partial | Some vectors controlled; significant gaps remain |
| 4 Insufficient | Controls exist but are too weak for the threat |
| 5 Missing | No control |

```
                    │ Low impact │ Medium impact │ High impact │ Critical impact │
────────────────────┼────────────┼───────────────┼─────────────┼─────────────────│
High likelihood     │ MEDIUM     │ HIGH          │ CRITICAL    │ CRITICAL        │
Medium likelihood   │ LOW        │ MEDIUM        │ HIGH        │ CRITICAL        │
Low likelihood      │ LOW        │ LOW           │ MEDIUM      │ HIGH            │
```

"Tested" means a test in `tests/test_controls.py` checks the control, and `tests/mutations.py`
shows that test failing when the control is removed (section 4.1).

---

## Q1. What are we working on?

### 1.1 What this repository is

A harness that measures two AWS services against a legacy AWS sample application and publishes the
evidence:

- **Act one.** AWS Continuum for code vulnerabilities scans the application, validates and
  prioritises findings, and proposes fix pull requests.
- **Act two.** AWS Transform custom migrates the application's AWS SDK and framework, run from its
  CLI (`atx`) on a laptop or in GitHub Actions.

The repository contains CloudFormation templates, shell scripts, a GitHub Actions workflow,
patches, recorded measurements and documentation. **It contains no application source.**
`legacy-app/fetch.sh` clones `aws-samples/unishop-monolith-to-microservices` at a pinned commit
(`legacy-app/fetch.sh:14`) and refuses any other (`legacy-app/fetch.sh:32`).

### 1.2 Components

| ID | Component | Where | Trust |
|---|---|---|---|
| C1 | Reader's workstation and AWS credentials | Reader | Trusted operator |
| C2 | This repository: templates, scripts, workflow, docs, evidence, patches | Published | Trusted, reviewed content |
| C3 | Upstream application, `aws-samples/unishop-monolith-to-microservices` @ `2ed240a` | GitHub | **Untrusted input** (known exploitable issues) |
| C4 | Sandbox stack, `infra/legacy-stack.yaml`: VPC, private EC2 running the app, Aurora MySQL, two S3 buckets, two KMS keys, logs, budget, alarms and an alert topic; optionally an internet-facing ALB and WAF (full list: `docs/resources.md`) | Reader's AWS account | Boundary under test |
| C5 | AWS Continuum: integration, environment, scans, issue store, fix pull requests; optional collector | AWS service, reader's account | Trusted service, untrusted output |
| C6 | AWS Security Agent agent space, `infra/agent-space.yaml` | Reader's AWS account | Trusted service |
| C7 | Continuum collector access role, `infra/collector-access.yaml` | Reader's AWS account | Trusted, scoped |
| C8 | Reader's source repository on GitHub, holding the application and the workflow | GitHub | Trusted, but its contents feed agents |
| C9 | GitHub Actions workflow, `infra/github-actions/workflows/cloud-modernization.yml`: job `modernize` (agent) and job `publish` | GitHub-hosted runners | Ephemeral; agent output untrusted |
| C10 | CI role, `infra/github-oidc-role.yaml` | Reader's AWS account | Trusted, scoped |
| C11 | AWS Transform custom service and the `atx` CLI agent | AWS service + runner | Trusted service, untrusted output |
| C12 | Third-party tooling: grype, Corretto, Gradle and Maven Central, GitHub Actions | Internet | Pinned where possible |
| C13 | Readers of the published repository and blog; operators of other deployments of the upstream workshop | Public | Third parties |

### 1.3 Network exposure modes

The sandbox stack has two modes, chosen by the `NetworkExposure` parameter
(`infra/legacy-stack.yaml:41`), which **defaults to `private`** (`:43`).

- **`private`** — no inbound path at all. The application instance sits in a private subnet with no
  public IP (`infra/legacy-stack.yaml:206`, `:268`); its security group has no ingress rule (`:476`); it is reached only by
  an SSM Session Manager port-forward (`:824`).
- **`edge-allowlist`** — an internet-facing Application Load Balancer
  (`infra/legacy-stack.yaml:610`) that accepts HTTP
  from one presenter address only (`:591`), behind a WAF web ACL whose default action is Block
  (`:662`, `:667`). The application accepts port 8080 from the load balancer's security group only
  (`:510`). The study uses this mode to give AWS Continuum a real path from an untrusted network.

CloudFormation rules refuse `edge-allowlist` with `0.0.0.0/0` or with the RFC 5737 placeholder
that is the parameter's default (`infra/legacy-stack.yaml:117`), so forgetting to set the address
fails closed.

### 1.4 Data flows

| ID | From → to | Data | Boundary | Protection |
|---|---|---|---|---|
| DF1 | C1 → AWS CloudFormation | Templates, parameters | — | SigV4, TLS |
| DF2 | Presenter → ALB → app (edge mode) | Demo HTTP traffic, demo logins | TB1 | **Plain HTTP**; CIDR allowlist + WAF |
| DF3 | C1 → SSM → app (private mode) | Demo HTTP traffic | TB1 | IAM, TLS (SSM) |
| DF4 | App → Aurora | SQL | TB7 | Security-group pinned; TLS not enforced |
| DF5 | App → Secrets Manager | Database credential | — | IAM, TLS |
| DF6 | C5 ↔ C8 | Source code; fix pull requests | TB3 | GitHub App / OAuth, or an S3 read role |
| DF7 | C5 collector ← AWS Config | Resource inventory | TB3 | Service role scoped by `aws:SourceArn` |
| DF8 | C9 → AWS STS → C11 | OIDC token → short-lived credentials | TB2 | Trust scoped to one repository and ref |
| DF9 | C11 agent ↔ transform-custom | Source code, plans, diffs | TB3 | SigV4, TLS |
| DF10 | Agent → working tree → bundle → `publish` → branch → pull request | Agent-written commits | TB4 | Read-only token in the agent job; bundle checked; human merge |
| DF11 | Runner → internet | Installers, Maven dependencies | TB6 | Pinned commits and digests where possible |
| DF12 | C9 → workflow artifacts | Measurements, agent worklogs | TB5 | Credentials redacted; 30-day retention |
| DF13 | C2 → C13 | Findings, evidence, patches, blog figures | TB5 | Review gates; nothing vendored |
| DF14 | C3 → C1 / runner | Application source at a pinned commit | TB6 | Commit pinned and verified |

### 1.5 Trust boundaries

| ID | Boundary | What crosses it |
|---|---|---|
| TB1 | Internet ↔ sandbox VPC | Nothing in private mode; presenter HTTP in edge mode |
| TB2 | GitHub ↔ AWS | An OIDC token, exchanged for credentials |
| TB3 | Reader's account ↔ AWS service-managed infrastructure | Code and context to Continuum and Transform; findings, patches and diffs back |
| TB4 | AI agent ↔ the runner, repository and credentials it can reach | Agent tool calls (shell commands) and their output |
| TB5 | This repository ↔ the public | Everything published, including findings about a live upstream |
| TB6 | Upstream and third-party sources ↔ the reader | Application source, installers, dependencies |
| TB7 | Application instance ↔ database inside the VPC | MySQL traffic |

### 1.6 Diagram

```mermaid
flowchart LR
  subgraph Public["Public (TB5)"]
    R[C13 readers and third parties]
    UP[C3 upstream app @ 2ed240a]
  end
  subgraph GH["GitHub (TB2, TB4)"]
    REPO[C8 reader's repository]
    subgraph WF["C9 workflow"]
      MOD["modernize: atx agent<br/>contents: read"]
      PUB["publish: push + PR<br/>no agent, no AWS"]
    end
  end
  subgraph AWS["Reader's AWS account"]
    subgraph VPC["C4 sandbox VPC (TB1, TB7)"]
      ALB["ALB + WAF<br/>edge mode only"]
      APP["App instance<br/>private subnet, IMDSv2"]
      DB[(Aurora MySQL)]
    end
    CI[C10 CI role, 3 actions]
    COLROLE[C7 collector role]
    SPACE[C6 agent space]
  end
  subgraph SVC["AWS service-managed (TB3)"]
    CONT[C5 AWS Continuum]
    TRANS[C11 AWS Transform custom]
  end
  UP -->|DF14 pinned fetch| REPO
  Presenter -->|DF2 HTTP, one CIDR| ALB --> APP -->|DF4| DB
  REPO <-->|DF6 code, fix PRs| CONT
  CONT -->|DF7| COLROLE
  MOD -->|DF8 OIDC| CI --> TRANS
  MOD <-->|DF9| TRANS
  MOD -->|DF10 bundle| PUB -->|branch, PR| REPO
  REPO -.->|DF13 published evidence| R
```

### 1.7 Assets

| Asset | Why it matters |
|---|---|
| The reader's AWS account and its other workloads | The sandbox runs code with known exploitable issues in it |
| The reader's AWS credentials and the CI role's session | A foothold in the account |
| The reader's source repository and its branches | Agents and bots write to it |
| The reader's money | Continuum bills per inference unit and scans daily by default; Transform bills per agent-minute |
| Third-party deployments of the upstream workshop | The published findings describe exploitable issues in an application others have deployed |
| The accuracy of what this repository publishes | Claims about two AWS services and about another team's sample |
| Sandbox data (synthetic users and baskets) | Low value, but real credentials to it exist |

### 1.8 Actors

| ID | Actor | Capability |
|---|---|---|
| TA1 | Internet opportunist | Scans for and exploits reachable services |
| TA2 | Someone with write access to the reader's repository, or who has taken over an account that has it | Edits workflows, triggers runs |
| TA3 | The reader, in a hurry | Wrong account, forgotten resources, broadened permissions |
| TA4 | Supply-chain adversary | Compromises an upstream, an action, an installer or a dependency |
| TA5 | Author of adversarial content aimed at AI agents | Plants instructions in code, comments or context that the agents read |
| TA6 | Attacker of other deployments of the upstream workshop | Uses published findings against deployments this repository does not control |
| TA7 | The AI agents themselves, acting wrongly but not maliciously | Produce changes that conflict, introduce defects or go beyond their brief |

### 1.9 Assumptions

| ID | Assumption | Basis |
|---|---|---|
| A-01 | The reader deploys into a dedicated sandbox account with no customer data | Required by the guard and the template's acknowledgement rule; cannot be verified by code |
| A-02 | The sandbox holds synthetic data only | The application is seeded with demo data; nothing in this repository loads real data |
| A-03 | AWS Continuum's exploit validation runs in AWS-managed infrastructure, not in the reader's account | AWS's GA announcement describes testing "in an isolated sandbox"; not independently verified here |
| A-04 | The account has its own CloudTrail trail | This repository does not create one; it is account-level |
| A-05 | AWS Continuum is offered in `us-east-1` and `us-west-2`; AWS Transform custom in `us-east-1` and not `us-west-2` | Service documentation at the time of writing; `us-east-1` is the only Region where both acts run |
| A-06 | GitHub-hosted runners are ephemeral and not shared between jobs | GitHub's documented runner model |

### 1.10 Invariants

These are the properties the repository promises. Each is tested (section 4.1).

| ID | Invariant | Enforced by |
|---|---|---|
| I1 | The application is never reachable from the public internet by default | `private` default (`infra/legacy-stack.yaml:43`); no ingress from `0.0.0.0/0` anywhere; rule refusing it in edge mode (`:117`) |
| I2 | The sample refuses to deploy into an account nobody approved | In-file allowlist (`infra/guard.sh:31`), checked first by `infra/deploy.sh:30` and `scripts/wire-agent-space.sh:24`; acknowledgement rules in both templates |
| I3 | No long-lived AWS credential anywhere in the repository or CI | GitHub OIDC (`infra/github-oidc-role.yaml`); no secrets in the workflow |
| I4 | No real account ID, ARN, token, hostname or customer name is committed | `detect-secrets`, the account-ID hook (`.pre-commit-config.yaml`), and `tests/test_controls.py` |
| I5 | Every deployed stack carries a TTL and a verified teardown path | Stack tags from `infra/deploy.sh:56`; `infra/ttl-check.sh:29` finds them; `infra/teardown.sh` |
| I6 | Published figures come from the sample application only, never a customer environment | Every measurement in `docs/` and `evidence/` is of the pinned upstream |
| I7 | Code with known issues and the repository's own code are kept separate | Section 1.11 |

### 1.11 Path segregation

| Code with known exploitable issues (the subject) | This repository's own code (held to a production bar) |
|---|---|
| The upstream application, fetched into `legacy-app/upstream/` and never committed (`.gitignore`) | `infra/`, `scripts/`, `tests/`, `infra/github-actions/` |
| `docs/patches/` — diffs of that application, which change it but do not make it safe | Everything else in the tree |

Nothing in the right-hand column is intentionally weak (`infra/legacy-stack.yaml:14-16`).

---

## Q2. What can go wrong?

### 2.1 STRIDE per element

Each cell names the threats in section 2.3 that apply. A dash means the category was considered and
nothing material found.

| Element | S | T | R | I | D | E |
|---|---|---|---|---|---|---|
| C4 app instance (edge mode) | T-01 | T-01 | T-22 | T-01, T-31 | T-01 | T-01, T-17 |
| C4 app instance (private mode) | — | — | T-22 | T-17 | — | T-17 |
| C4 Aurora | — | T-32 | T-22 | T-19, T-33 | — | T-32 |
| C4 S3 buckets | — | T-29 | T-22 | T-21 | — | — |
| C5 Continuum | T-04 | T-29, T-30 | T-35 | T-04 | T-14 | T-04 |
| C7 collector role | T-16 | — | — | T-16 | — | T-16 |
| C8 reader's repository | T-23 | T-20, T-30 | — | — | — | T-20 |
| C9 workflow `modernize` | T-02 | T-24, T-25, T-29 | T-22 | T-26 | T-14 | T-18, T-20 |
| C9 workflow `publish` | — | T-20 | — | — | — | T-20 |
| C10 CI role | T-02 | — | T-22 | — | — | T-18 |
| C11 Transform agent | — | T-29, T-30 | T-35 | T-26 | T-14 | T-18 |
| C2 published content | — | — | T-35 | T-08, T-28 | — | — |
| DF14 / C12 supply chain | T-24 | T-06, T-24 | — | — | — | T-24 |
| C1 reader's deploy | — | — | — | — | T-14 | T-03, T-07, T-10, T-15 |

### 2.2 OWASP cross-checks

**OWASP Top 10 (2021), applied to the application under test.** These are the subject of the study,
inventoried in `docs/findings-baseline.md` and contained by T-01's controls, not fixed by this
repository.

| Category | In the application | Finding |
|---|---|---|
| A01 Broken access control | Authorization chain that permitted every route; a basket readable by any user's UUID | F-01; the IDOR in §3c |
| A02 Cryptographic failures | Database password committed in plain text | F-02 |
| A03 Injection | MyBatis 3.2.2 with published CVEs; every mapper uses `#{}`, so predicted unreachable | F-05 |
| A05 Security misconfiguration | Developer tools packaged into the production artifact | §3b |
| A06 Vulnerable and outdated components | 247 advisory matches covering 241 CVEs at baseline | `docs/act-two-results.md` §5 |
| A07 Identification and authentication failures | Account identity taken from an unverified email | §3c |

**OWASP Top 10 CI/CD Security Risks, applied to the workflow.**

| Risk | Status here | Threat |
|---|---|---|
| CICD-SEC-1 Insufficient flow control | Agent changes reach the repository only as a pull request that a person merges | T-20, T-30 |
| CICD-SEC-2 Inadequate identity and access management | OIDC trust scoped to one repository and ref; three actions, one scoped to two packages | T-02, T-18 |
| CICD-SEC-3 Dependency chain abuse | Actions pinned by commit; grype by digest; the `atx` installer is not independently pinned | T-24 |
| CICD-SEC-4 Poisoned pipeline execution | Manual dispatch only; repository content still reaches an agent with trusted tools | T-23, T-29 |
| CICD-SEC-5 Insufficient pipeline-based access controls | The agent job's repository token is read-only and not persisted | T-20 |
| CICD-SEC-6 Insufficient credential hygiene | No stored credentials; worklogs redacted | T-26 |
| CICD-SEC-7 Insecure system configuration | GitHub-hosted runners; nothing self-hosted | — |
| CICD-SEC-8 Ungoverned usage of third-party services | Continuum's GitHub App and the Transform service are named and scoped | T-04 |
| CICD-SEC-9 Improper artifact integrity validation | The bundle is verified and checked to extend the base commit before it is pushed | T-20 |
| CICD-SEC-10 Insufficient logging and visibility | Run logs and redacted worklogs kept 30 days | T-22 |

**OWASP Top 10 for LLM Applications (2025), applied to the two agents.**

| Risk | Status here | Threat |
|---|---|---|
| LLM01 Prompt injection | Agents read repository content and business context; neither can be fully sanitised | T-29 |
| LLM02 Sensitive information disclosure | The reader's code goes to both services by design; agent logs could carry secrets | T-26 |
| LLM05 Improper output handling | Agent output is code; it enters only through a reviewed pull request | T-20, T-30 |
| LLM06 Excessive agency | The Transform agent runs with every tool call trusted (`-t`); bounded by a scoped role, a read-only token, a budget and an ephemeral runner | T-18, T-29 |
| LLM09 Misinformation | AI-written fixes measured to conflict and to introduce defects | T-30 |
| LLM10 Unbounded consumption | Transform capped by `--limit`; Continuum has no equivalent cap | T-14 |

### 2.3 Threat register

Threat IDs T-01 to T-15 keep their original meanings so that references in the templates and
scripts stay valid; T-16 onwards were added in this revision. T-13 is closed and listed for
completeness.

#### T-01 — An internet-reachable application with known exploitable issues becomes an attack asset

- **Path.** A reader deploys in edge mode with a wide or shared presenter address, or edits the
  security groups. An opportunist (TA1) reaches the application and uses its documented
  authorization flaws (F-01) to read data, run code or pivot.
- **Controls.** `private` by default (`infra/legacy-stack.yaml:43`); no rule anywhere admits
  `0.0.0.0/0`; the edge rule refuses `0.0.0.0/0` and the placeholder (`:117`); the application is in
  a private subnet routed through NAT (`:206`, `:268`); it accepts traffic only from the load
  balancer's security group (`:510`); a WAF with default Block in front (`:662`, `:667`); IMDSv2
  required with hop limit 1, so the application cannot hand out instance credentials (`:571`);
  HTTPS-only egress (T-17); a TTL (T-10). `infra/deploy.sh:42` refuses edge mode without an explicit
  address.
- **Residual.** An address shared by many people — a corporate NAT, a conference network — admits
  all of them in edge mode. The demo traffic is plain HTTP (T-31).
- **Rating.** Inherent Critical (High likelihood, Critical impact). Residual **Low** in private
  mode; **Medium** in edge mode, from the shared-address case.
- **Completeness.** 1 Complete in private mode; 2 Adequate in edge mode. Tested.

#### T-02 — CI credentials are abused to act in the reader's account

- **Path.** Someone (TA2) obtains a token that the CI role trusts and assumes it.
- **Controls.** No stored credential: the role is assumed from GitHub's OIDC provider
  (`infra/github-oidc-role.yaml`). The trust requires `aud = sts.amazonaws.com` (`:138`) and a
  subject naming one repository and one ref (`:143`), in either the documented or the immutable
  subject form; the ref parameter refuses wildcards.
- **Residual.** Anyone who can push to that ref can change the workflow and use the role. That is
  inherent to the design and bounded by T-18.
- **Rating.** Inherent High. Residual **Low**.
- **Completeness.** 2 Adequate. Tested.

#### T-03 — Broad IAM in a published sample is copied into other accounts

- **Path.** A sample's IAM becomes a template others copy (TA3). Broad grants propagate.
- **Controls.** The application role holds `AmazonSSMManagedInstanceCore`, log writes to its own
  group and `GetSecretValue` on its own secret only (`infra/legacy-stack.yaml:531`, `:551`). The CI
  role holds three actions (T-18). The collector role holds one action on one collector
  (`infra/collector-access.yaml:109`).
- **Residual.** `AmazonSSMManagedInstanceCore` is an AWS-managed policy broader than port-forwarding
  needs. Standard for SSM-managed instances.
- **Rating.** Inherent Medium. Residual **Low**.
- **Completeness.** 2 Adequate. Tested.

#### T-04 — The source-code connection grants Continuum more than it needs

- **Path.** Authorising Continuum's GitHub App for every repository in an organization lets it read
  them and open pull requests on them.
- **Controls.** Documented: install the App on the one repository. An S3 source avoids the App
  entirely and is driven from the CLI. The Transform workflow needs no personal access token: it
  uses the job's own short-lived repository token.
- **Residual.** Scope is a choice the reader makes in GitHub; nothing in this repository can enforce
  it.
- **Rating.** Inherent Medium. Residual **Low**.
- **Completeness.** 3 Partial (documentation only).

#### T-05 — Continuum's exploit validation attacks infrastructure in the reader's account

- **Path.** If validation ran against the deployed sandbox, attack traffic and its effects would land
  in the reader's account.
- **Controls.** Per A-03, validation runs in AWS-managed infrastructure. The environment's
  `network.allowedDomains` setting limits which domains its agents may contact during a build;
  setting it narrows that further.
- **Residual.** A-03 is the service's statement, not verified here.
- **Rating.** Inherent Medium. Residual **Low**.
- **Completeness.** 3 Partial.

#### T-06 — Old dependencies resolved from public registries are tampered with

- **Path.** Building the application resolves 2019-era artifacts from Maven Central. A compromised
  or confusable artifact (TA4) would run during the build.
- **Controls.** Exact versions; HTTPS to Maven Central; builds run on an ephemeral runner or the
  reader's machine against a pinned tree (`legacy-app/fetch.sh:14`, `:32`).
- **Residual.** Gradle dependency verification is not enabled, because the upstream does not ship
  checksums and this repository does not modify its build beyond the published patches.
- **Rating.** Inherent Medium. Residual **Low**.
- **Completeness.** 3 Partial. The pinned fetch is tested.

#### T-07 — The sample is deployed into the wrong account

- **Path.** A reader (TA3) deploys with whatever credentials are in the shell — possibly a
  production account.
- **Controls.** `infra/guard.sh` refuses any account not in its in-file allowlist (`:31`, `:53`),
  which ships **empty** and cannot be set from the environment; refuses an unsupported Region
  (`:61`); refuses an organization management account that has members (`:68`); requires an explicit
  acknowledgement (`:94`). `infra/deploy.sh` runs the guard before deploying anything (`:30`). Both
  templates carry their own acknowledgement rule (`infra/legacy-stack.yaml:109`,
  `infra/agent-space.yaml:138`), so deploying a template directly still needs a deliberate value.
- **Residual.** A reader can edit the guard, or call CloudFormation directly with the
  acknowledgement value. Both are deliberate acts.
- **Rating.** Inherent High. Residual **Low**.
- **Completeness.** 1 Complete. Tested, including that an exported variable cannot approve an
  account and that nothing deploys when the guard refuses.

#### T-08 — A secret, account ID or internal name is published

- **Path.** A contributor commits a credential or identifier, and public history keeps it.
- **Controls.** `detect-secrets` with an audited baseline; a whole-word account-ID hook
  (`.pre-commit-config.yaml`); a test that scans every published file
  (`tests/test_controls.py`); no database password anywhere in the templates
  (`infra/legacy-stack.yaml:439`). The repository is published as a fresh export with no history.
- **Residual.** `docs/findings-baseline.md` quotes the upstream's own committed database password,
  which is already public upstream and is the subject of finding F-02. It is not this repository's
  secret.
- **Rating.** Inherent High. Residual **Low**.
- **Completeness.** 1 Complete. Tested.

#### T-09 — Published figures come from a real environment

- **Path.** A blog figure is captured from a customer or production environment.
- **Controls.** Invariant I6: every measurement in `docs/` and `evidence/` is of the pinned upstream
  in a sandbox.
- **Rating.** Inherent High. Residual **Low**.
- **Completeness.** 2 Adequate (procedural).

#### T-10 — Resources are left running unattended

- **Path.** A sandbox with a known-exploitable application keeps running after the study, accruing
  cost with nobody watching.
- **Controls.** `infra/deploy.sh` tags every stack `Project` and `TTLHours` (`:56`);
  `infra/ttl-check.sh` finds project stacks by tag (`:29`), reports overdue and untagged ones, and
  says so explicitly when it finds none (`:92`); `infra/teardown.sh` removes only the named stack
  after the operator types its name (`:28`); a budget with alerts (`infra/legacy-stack.yaml:691`).
  Alarms on the instance's status checks and the database's CPU, and every event for the Aurora
  cluster, are emailed to the alert address through one encrypted topic
  (`infra/legacy-stack.yaml:778`, `:770`).
  The Aurora cluster has deletion protection on (`infra/legacy-stack.yaml:443`), so nothing short
  of the confirmed teardown, which turns it off for that cluster alone, deletes the database.
- **Residual.** Detection, not enforcement: nothing deletes a stack on a timer, by design. The
  authors' own sandbox ran well past its TTL while this model was written, which is the evidence
  that a reminder is not a control.
- **Rating.** Inherent High. Residual **Medium**.
- **Completeness.** 3 Partial. The detection is tested.

#### T-12 — The application under test is exploitable (accepted)

- The study's subject. Nothing is added by this repository: every issue is present upstream at the
  pinned commit. Contained by T-01, T-07 and T-10. **Accepted.**

#### T-13 — Old dependencies in this repository raise standing alerts (closed)

- Closed because the application is fetched, not vendored. Tested.

#### T-14 — The study costs more than the reader expects

- **Path.** A Continuum environment starts a scan on creation even when set to manual-only, and by
  default scans again **every day** (`scanFrequency` defaults to `P1D`); each scan is billed per
  inference unit, with no cap the reader can set. The environment outlives the stack. Transform
  bills per agent-minute.
- **Controls.** The guard's reminders (`infra/guard.sh`), the teardown script's delete commands for
  the environment, collector and integration (`infra/teardown.sh:77`), the budget alarm, and
  `--limit` on every Transform leg (`infra/github-actions/scripts/run-leg.sh:85`).
- **Residual.** No hard cap on Continuum spend. The budget alerts after the fact.
- **Rating.** Inherent High. Residual **Medium**.
- **Completeness.** 3 Partial. The teardown text is tested.

#### T-15 — The sample is deployed in a Region where the services do not run

- **Controls.** The guard allows `us-east-1` and `us-west-2` only (`infra/guard.sh:61`); the workflow
  pins `us-east-1`, the only Region where both acts run (A-05).
- **Rating.** Inherent Medium. Residual **Low**.
- **Completeness.** 1 Complete. Tested.

#### T-16 — Confused deputy on the collector role and the sandbox's service roles

- **Path.** A role trusting `continuum.amazonaws.com` with no source condition would let any
  Continuum environment in the account read this collector's inventory. The same holds for the
  sandbox's roles trusted by VPC Flow Logs and RDS Enhanced Monitoring, and for its alert topic.
- **Controls.** The trust requires `aws:SourceAccount` and an `aws:SourceArn` naming one environment
  (`infra/collector-access.yaml:99`, `:101`); one action on one collector (`:109`); a rule refusing a
  cross-account collector the template does not cover. The flow-log and Enhanced Monitoring roles
  trust their services only with this account as `aws:SourceAccount` and a source ARN in it
  (`infra/legacy-stack.yaml:158`, `:471`), and the alert topic takes
  publishes only from this account's alarms and databases (`:746`).
- **Rating.** Inherent High. Residual **Low**.
- **Completeness.** 1 Complete. Tested.

#### T-17 — A compromised application uses the network to exfiltrate or call home

- **Path.** Exploited in edge mode (T-01), the application reaches out to the internet.
- **Controls.** Egress is HTTPS only, plus MySQL to the database security group
  (`infra/legacy-stack.yaml:488`, `:500`). The database has no egress (`:411`). VPC flow logs record
  every connection (`:170`).
- **Residual.** HTTPS to any address is still allowed; a call-home over 443 works.
- **Rating.** Inherent High. Residual **Medium** in edge mode, **Low** in private mode.
- **Completeness.** 2 Adequate. Tested.

#### T-18 — The CI role is broader or longer-lived than the job needs

- **Path.** The agent runs with every tool call trusted. If its instructions are subverted (T-29),
  whatever the role allows, the agent can do.
- **Controls.** Three `transform-custom` actions, what the `atx` CLI was observed to use:
  `ConverseStream` and `ListTransformationPackageMetadata`, which have no resource types in the Service
  Authorization Reference and so need `Resource: '*'`, and `ExecuteTransformation`, scoped to the two
  AWS-managed definitions' package ARNs. Plus the service-linked role creation, conditioned on the
  service name (`infra/github-oidc-role.yaml:167`, `:179`). Tested under session policies of exactly
  these grants with CLI 3.23.0: a full `def exec` of `AWS/java-aws-sdk-v1-to-v2` on a one-file
  repository completed and committed its migration, and `AWS/spring-boot-version-upgrade` started,
  with no access-denied error. CLI 3.22.1 did not call `ExecuteTransformation` and 3.23.0 does, which
  a CI run found; a CLI upgrade can change what is needed. It cannot create, publish, share or delete
  transformation definitions or knowledge items. Session
  length equals the job timeout (`:123`, workflow `:182`).
- **Residual.** Within those actions the agent can spend agent-minutes, bounded by `--limit` per leg
  and the job timeout. A complete two-leg run under exactly this policy succeeded in GitHub Actions on
  2026-11-16: both legs finished within budget (46.6 and 82.1 agent-minutes), the baseline jar was
  byte-identical to the earlier run's, and the result was pushed by the job with no AWS access.
- **Rating.** Inherent High. Residual **Low**.
- **Completeness.** 2 Adequate. Tested.

#### T-19 — Sandbox data at rest is exposed

- **Controls.** Aurora storage encrypted (`infra/legacy-stack.yaml:440`); EBS encrypted (`:575`); log
  groups encrypted with a customer managed key with rotation (`:273`); the database credential is
  generated and held by Secrets Manager (`:439`).
- **Rating.** Inherent Medium (synthetic data). Residual **Low**.
- **Completeness.** 1 Complete. Tested.

#### T-20 — An agent, or a bot, writes to the repository outside review

- **Path.** An agent with a write-scoped token pushes to `main`, rewrites branches or tampers with
  the workflow itself.
- **Controls.** Two jobs. `modernize` runs the agent with `contents: read` and a checkout that does
  not persist the token (workflow `:81`, `:101`). Its commits leave as a git bundle (`:295`).
  `publish` runs no agent and holds no AWS credentials (`:319`); it checks the bundle extends the
  base commit (`:354`) and pushes it to a new branch, with credentials for that one push (`:357`).
  Merging stays a human decision.
- **Residual.** `publish` pushes whatever the agent committed; review is the control on content.
  Continuum's bot opens pull requests directly; those are reviewed the same way.
- **Rating.** Inherent High. Residual **Low**.
- **Completeness.** 1 Complete. Tested.

#### T-21 — Sandbox buckets are exposed or used without TLS

- **Controls.** All four Block Public Access settings on both buckets; bucket owner enforced; both
  refuse requests without TLS (`infra/legacy-stack.yaml:355`, `:387`).
- **Rating.** Inherent Medium. Residual **Low**.
- **Completeness.** 1 Complete. Tested.

#### T-22 — Activity in the sandbox cannot be reconstructed

- **Controls.** VPC flow logs (`infra/legacy-stack.yaml:170`); the application log group; Aurora
  audit and error logs exported (`:446`); S3 server access logs for the context bucket, delivered
  through an explicit grant (`:362`) — before that grant existed they were most likely not being
  delivered at all, because bucket-owner-enforced buckets need one; the log bucket's own access
  logs, written to itself and expired after seven days, because each delivery is itself logged;
  the context bucket's access logs and replaced object versions, expired after 30 days
  (`:349`); in edge mode, the load balancer's access logs, delivered to the log bucket through
  their own grant and expired after 30 days (`:620`, `:372`);
  WAF sampled requests; GitHub
  Actions run logs and redacted worklogs.
- **Residual.** Seven- and thirty-day log retention, sized for a sandbox. The template creates no
  CloudTrail trail (A-04).
- **Rating.** Inherent Medium. Residual **Low**.
- **Completeness.** 2 Adequate. The log-delivery grant, the self-logging expiry, the context
  bucket's lifecycle and the load balancer's access logs are tested.

#### T-23 — The workflow is triggered by someone who should not

- **Controls.** Manual dispatch is the only trigger (workflow `:31`): no `pull_request`,
  `pull_request_target` or `push`. Dispatching needs write access to the repository.
- **Rating.** Inherent High. Residual **Low**.
- **Completeness.** 1 Complete. Tested.

#### T-24 — A tool the workflow downloads is replaced

- **Controls.** Every action pinned to a full commit, tag in a comment; grype installed from its
  release tarball and checked against a pinned SHA-256 (workflow `:65`, `:145`), which was read from
  the release's checksums and confirmed by hashing the download independently.
- **Residual.** The AWS Transform CLI comes from AWS's own installer (`:164`), which verifies its
  archive against a checksum from the same origin; there is no independent pin. Corretto is fetched
  and verified by `actions/setup-java`.
- **Rating.** Inherent High. Residual **Low**.
- **Completeness.** 2 Adequate. Tested.

#### T-25 — Workflow inputs become shell code

- **Controls.** Inputs reach scripts through environment variables, never as template expressions
  inside `run:` blocks; `limit_minutes` is rejected unless it is a whole number (workflow `:112`).
- **Rating.** Inherent Medium (dispatch needs write access). Residual **Low**.
- **Completeness.** 1 Complete. Tested.

#### T-26 — Credentials or secrets leak through workflow artifacts

- **Path.** The agent's worklogs record its shell commands and their output. GitHub masks secrets in
  step logs, not in uploaded files. A single `env` in a worklog would publish a working session to
  anyone who can read the repository.
- **Controls.** The three AWS credential values are removed by literal replacement before upload,
  and the step refuses to upload a worklog that still contains one (workflow `:267`); retention is
  30 days; credentials are short-lived.
- **Residual.** Other sensitive values the agent might print are not known to the workflow and are
  not redacted.
- **Rating.** Inherent High. Residual **Low**.
- **Completeness.** 2 Adequate. Tested against a token containing `+ / . | & \ =`.

#### T-27 — Vulnerable or third-party code is redistributed

- **Controls.** The application is fetched at a pinned commit, never vendored; a test fails if its
  source or any archive appears in the tree. `docs/patches/` are modifications of the upstream's
  MIT-0 sample code. No upstream documentation, which is CC-BY-SA-4.0, is reproduced
  (`THIRD-PARTY-LICENSES`).
- **Rating.** Inherent Medium. Residual **Low**.
- **Completeness.** 1 Complete. Tested.

#### T-28 — Publishing the findings exposes other deployments of the upstream workshop

- **Path.** The upstream repository is live and not archived; it has been forked dozens of times and
  is AWS workshop code that people have deployed. `docs/findings-baseline.md` names its exploitable
  endpoints — for example, a basket readable by any user's identifier, and an unauthenticated route
  returning the instance identity document. There is no payload, but none is needed. Anyone (TA6)
  can use the published findings against deployments this repository does not control.
- **Controls.** The upstream's owners have been contacted before publication (confirmed by the
  author, 2026-11-15). The findings describe what is already present in a public repository;
  publication raises their visibility rather than creating them. The issues fall outside the formal
  vulnerability-reporting path for AWS services, but the reasoning behind coordinated disclosure
  applies.
- **Residual.** Whether the upstream is fixed, archived or carries a warning is its owners' call.
  The endpoints in `docs/findings-baseline.md` remain present at the pinned commit.
- **Rating.** Inherent **High** (Medium likelihood, High impact). Residual **Medium**.
- **Completeness.** 3 Partial. Owners contacted (section 3.3).

#### T-29 — Adversarial content steers an agent

- **Path.** Both agents read material the reader does not fully control: Continuum reads the code
  and the business-context bucket; the Transform agent reads the code and runs shell commands with
  every tool call trusted. Instructions planted in comments, documentation or context (TA5) could
  steer either one.
- **Controls.** The code is the upstream at a pinned commit, so its content is known
  (`legacy-app/fetch.sh:14`). The Transform agent runs on an ephemeral runner with a read-only,
  unpersisted repository token (T-20), a role that cannot change transformation definitions (T-18),
  a budget, and redacted logs (T-26); its changes reach the repository only through review. The
  context bucket is private and writable only with the account's own credentials.
- **Residual.** The runner's outbound network is unrestricted, so a subverted agent could send the
  code it was given — the reader's own code — or its scoped, short-lived session elsewhere. A
  subverted Continuum could mis-rank findings.
- **Rating.** Inherent High. Residual **Medium**.
- **Completeness.** 3 Partial.

#### T-30 — AI-written changes introduce defects

- **Path.** Measured, not hypothetical: in act one, Continuum's fix pull requests conflicted with each
  other, two individually correct ones together stopped the application serving requests, and the
  remediation introduced two new high-severity findings in a file it wrote
  (`docs/findings-baseline.md` §3f, §3g). In act two, the only automated gate is compilation; the
  agent's own verification reported a runtime startup failure (`docs/act-two-results.md` §6c).
- **Controls.** Every change enters through a pull request that a person merges; act one merged
  fixes one at a time and re-scanned after merging; the published patches record exactly what
  changed, except one line in act one's patch, where a public dummy bcrypt constant is written as two
  string literals; the compiled classes are byte-identical (`docs/act-two-results.md` §9).
- **Residual.** The application has no tests, so neither service's changes are verified at runtime.
- **Rating.** Inherent High. Residual **Medium**.
- **Completeness.** 3 Partial.

#### T-31 — Demo traffic in edge mode is unencrypted

- **Path.** The edge listener is HTTP on port 80 (`infra/legacy-stack.yaml:638`, `:648`). Demo logins
  and session tokens cross the internet in plain text between the presenter and the load balancer.
- **Controls.** One presenter address; synthetic users only; `private` mode, with SSM's TLS
  port-forward, is the default.
- **Residual.** HTTPS needs a domain and certificate that a sample cannot supply for every reader.
- **Rating.** Inherent Medium. Residual **Low**. **Accepted** (section 3.3).
- **Completeness.** 3 Partial.

#### T-32 — The application connects to the database as its administrator

- **Path.** The application reads the cluster's master credential (`infra/legacy-stack.yaml:438`,
  `:551`), so a compromised application has full control of the database.
- **Controls.** The database holds synthetic data and is reachable only from the application's
  security group.
- **Residual.** A separate least-privilege database user would need changes to the upstream
  application's configuration.
- **Rating.** Inherent Medium. Residual **Low**. **Accepted** (section 3.3).
- **Completeness.** 3 Partial.

#### T-33 — Database traffic inside the VPC is not encrypted

- **Path.** Aurora MySQL does not require TLS by default, and the template does not set
  `require_secure_transport`.
- **Controls.** The traffic stays between two security groups that admit only each other.
- **Rating.** Inherent Low. Residual **Low**. **Accepted.**
- **Completeness.** 4 Insufficient for production; acceptable for a sandbox.

#### T-34 — The deployed template is not the one that was reviewed

- **Path.** A live stack runs an older template than the one reviewed here.
- **Controls.** cfn-lint, checkov and the control tests on every change. On 2026-11-16 both live stacks
  were updated to the reviewed templates through change sets inspected before execution: the CI role
  changed in place and was then exercised by a full CI run (T-18); in the sandbox every resource
  changed in place except the application instance, which was replaced while it held no application
  or data, and no ingress was added. Aurora was modified in place, so its data was untouched.
- **Rating.** Residual **Low**. Re-applies whenever the templates change.

#### T-35 — The published evidence cannot be shown to come from the services

- **Path.** Free, offline verification proves the evidence files are consistent with the claims; it
  cannot prove that AWS Continuum or AWS Transform produced them. A sceptical reader cannot tell a
  real capture from a fabricated one, and re-running act one would not reproduce it, because the
  service is non-deterministic.
- **Controls.** Service-side identifiers and timestamps are kept in the published captures; every
  measurement names its tool, version and date; the cloud run of act two is independent of the
  laptop run and reproduces its deterministic numbers to the byte (`docs/act-two-results.md` §6c).
- **Residual.** Act one is an archive of evidence with a replay path, not something a third party can
  reproduce.
- **Rating.** Inherent Medium. Residual **Medium**.
- **Completeness.** 3 Partial.

---

## Q3. What are we going to do about it?

### 3.1 Mitigation register

| ID | Mitigation | Threats | State |
|---|---|---|---|
| M-01 | `private` by default; no ingress from anywhere; edge only from one address behind a default-Block WAF | T-01 | Implemented, tested |
| M-02 | Application in a private subnet; IMDSv2 with hop limit 1 | T-01 | Implemented, tested |
| M-03 | Application egress HTTPS only, plus MySQL to the database | T-17 | Implemented, tested |
| M-04 | Account guard with an empty in-file allowlist, Region and organization checks, acknowledgement; run by `deploy.sh` | T-07, T-15 | Implemented, tested |
| M-05 | Stack tags, tag-based TTL check, confirmed teardown, budget | T-10, T-14 | Implemented, tested |
| M-06 | OIDC trust to one repository and ref; three actions, one scoped to two packages; session equal to job length | T-02, T-18 | Implemented, tested |
| M-07 | Two-job workflow: agent with a read-only, unpersisted token; push from a job with no agent | T-20 | Implemented, tested |
| M-08 | Actions pinned by commit; grype by digest | T-24 | Implemented, tested |
| M-09 | Inputs through environment variables; numeric check | T-25 | Implemented, tested |
| M-10 | Credential redaction of worklogs before upload; 30-day retention | T-26 | Implemented, tested |
| M-11 | Encryption at rest everywhere; TLS-only buckets; Block Public Access | T-19, T-21 | Implemented, tested |
| M-12 | Collector role scoped by source account and environment | T-16 | Implemented, tested |
| M-13 | Flow logs, application and database logs, delivered S3 access logs | T-22 | Implemented, partly tested |
| M-14 | Secret scanning, account-ID guard, published-tree scan, fresh export | T-08 | Implemented, tested |
| M-15 | Fetch at a pinned, verified commit; nothing vendored | T-06, T-13, T-27 | Implemented, tested |
| M-16 | Continuum cleanup commands and cost reminders | T-14 | Implemented, tested |
| M-17 | Corrected claims; tool, version and date on every number | T-35 | Implemented, partly tested |
| M-18 | Tell the upstream's owners before publishing endpoint-level findings | T-28 | Done — owners contacted (2026-11-15) |
| M-20 | Restrict the runner's outbound network for the agent job | T-29 | Not planned; see 3.3 |

### 3.2 Changes made in this revision

Found by reading the published tree as threat-model input, and fixed before publication:

| Gap | Threat | Fix |
|---|---|---|
| TTL tags were never applied by the documented deploy, and the TTL check looked for two fixed stack names, so a reader's stack was invisible and the check reported clean | T-10 | `infra/deploy.sh` tags; `infra/ttl-check.sh` finds stacks by tag |
| The account guard was not on the deploy path, and read its allowlist from the environment | T-07 | `deploy.sh` runs it first; in-file allowlist only |
| Application egress was all protocols to anywhere | T-17 | HTTPS out, MySQL to the database |
| The context bucket's access logs were most likely never delivered | T-22 | Explicit log-delivery grant |
| Buckets accepted plain HTTP | T-21 | TLS-only policies |
| Teardown left the daily-billing Continuum environment running | T-14 | Delete commands for environment, collector and integration |
| The CI role granted `transform-custom:*` | T-18 | Seven actions, tested |
| CI credentials lasted one hour against a seven-hour job | T-18 | Seven-hour session |
| Worklogs were uploaded unredacted | T-26 | Literal-replacement redaction, fail-closed |
| The agent held a write-scoped, persisted repository token | T-20 | Two-job split |
| grype came from a moving branch through a pipe to `sh`; actions pinned by tag | T-24 | Digest and commit pins |
| Workflow inputs were expanded inside shell scripts | T-25 | Environment variables, numeric check |
| The agent space's description, read by Continuum as context, said the application is never internet-reachable | — | Corrected |
| The flow-log and Enhanced Monitoring roles trusted their services with no source condition | T-16 | `aws:SourceAccount` and `aws:SourceArn` |
| Nothing alerted on an unhealthy instance or database | T-10 | Status-check and CPU alarms and database events, through one encrypted topic |
| The context bucket kept every replaced object version | T-22 | Lifecycle rules for versions and access logs |
| No document listed every resource created | — | `docs/resources.md`, tested against the templates |
| Edge mode's load balancer access logs were off | T-22 | On, to the log bucket through their own grant, expired after 30 days |

### 3.3 Owner decisions and accepted risks

| Item | Decision needed | Current position |
|---|---|---|
| T-28 | Whether, when and how to tell the upstream's owners before publishing endpoint-level findings | **Closed.** Owners contacted before publication (2026-11-15) |
| T-31 | Accept plain HTTP in edge mode | Accepted: synthetic users, one address, private is the default |
| T-32 | Accept the application using the database's master credential | Accepted: synthetic data, security-group isolation |
| T-33 | Accept unencrypted database traffic inside the VPC | Accepted for a sandbox |
| T-19 | Accept AWS-managed rather than customer managed keys for Aurora storage, Performance Insights and the context bucket (trivy AWS-0079, AWS-0078, AWS-0132) | Accepted: everything is encrypted at rest; synthetic data in a short-lived sandbox. Log groups do use a customer managed key with rotation |
| T-19 | Accept a one-day Aurora backup retention (trivy AWS-0077) | Accepted: synthetic data, eight-hour default TTL |
| T-29 / M-20 | Restricting the runner's egress would need a self-hosted runner or a network proxy, which a sample cannot assume | Accepted at Medium, with the controls listed |
| T-10 | No automatic teardown | Accepted: deleting a running environment on a timer is its own incident |
| T-14 | No hard cap on Continuum spend | Accepted: no such setting exists; disclosed in the README |

---

## Q4. Did we do a good job?

### 4.1 Control tests

`tests/test_controls.py` holds 57 offline tests, each named for the control or threat it backs.
The shell-script tests run `guard.sh`, `deploy.sh` and `ttl-check.sh` against a fake `aws` that
answers from canned data and records every call, so they check behaviour — for example, that
nothing is deployed when the guard refuses — rather than text.

`tests/mutations.py` removes or weakens 29 controls one at a time in a scratch copy and confirms the
matching test fails. **All 29 are killed.** A mutation that left its test passing would mean that
test checks nothing.

`tests/test_citations.py` resolves every `path:line` citation in this document and checks that the
cited line still says what the model relies on. Line numbers move whenever a cited file changes, and
a citation that points at the wrong line sends a reviewer to unrelated code.

All three run in `scripts/check.sh`, with cfn-lint, checkov, ShellCheck, the pre-commit hooks,
actionlint and zizmor.

### 4.2 Scanner results

Recorded on a standalone copy of this tree, with no history, as it is published.

| Tool | Result |
|---|---|
| cfn-lint | 4 templates, no errors or warnings (one documented, resource-scoped suppression: W3037 for the `continuum` IAM prefix, which the tool does not yet know) |
| checkov (CloudFormation) | 86 passed, 0 failed, 0 skipped. The log bucket logs itself rather than skipping CKV_AWS_18 |
| cfn_nag | 0 warnings. Four rules are suppressed in the templates, each with its reason: W56 (HTTP listener, T-31), W5 (HTTPS egress, T-17), W11 (actions with no resource types, T-18) and W28 (the collector role's name) |
| gitleaks | 0 findings. `.gitleaks.toml` keeps the default rules and skips `.secrets.baseline`, whose entries are hashes of audited non-secrets |
| ShellCheck | 11 scripts, clean at warning level |
| pre-commit | 9 hooks pass, including `detect-secrets` and the account-ID guard |
| actionlint | Clean |
| zizmor (auditor persona) | 0 findings |
| Control tests | 57 pass |
| Citation tests | Every `path:line` in this document resolves and is anchored |
| Mutation check | 29 / 29 killed |

Results from the content and code-security scanners required for publication are recorded with
the review, not in this document, so that the published tree does not carry review identifiers.

### 4.3 What was checked against external guidance

- **AWS documentation**, read directly: Continuum's `create-environment` reference (the `P1D` default,
  `PT0H`, `network.allowedDomains`, `patchCreationPolicy`), its scan-triggering guide (the scan on
  creation), its CLI command list (the delete commands in `teardown.sh`), and the AWS Transform
  continuous-modernization guide (AWS-managed compute runs analyses only).
- **AWS-managed IAM policies**, read from IAM: `AWSTransformCustomExecuteTransformations` and
  `AWSTransformCustomManageTransformations`, which define the action names the CI role uses.
- **Threat-category coverage** was cross-checked against the AWS threat-modelling knowledge base's
  categories for IAM roles, network endpoints, GenAI usage and customer code execution.

### 4.4 Re-review triggers

Revisit this model when any of these changes: a new trust boundary or ingress path; a new
credential or role; a change to `infra/` or `infra/github-actions/`; a new agent or a new tool call
an agent may make; a change in either service's billing or Region availability; or the upstream
being archived, fixed or moved.

### 4.5 Known gaps

Stated plainly, because a reader should not have to infer them:

1. **No independent review.** This is the author's model.
2. **The live stacks match this revision as of 2026-11-16** (T-34). A later template change needs the
   same reviewed change-set step.
3. **The CI role's grants depend on the `atx` CLI version.** A full two-leg run under exactly its
   three actions succeeded in CI on 2026-11-16 (T-18), but CLI 3.23.0 needed one more action than
   3.22.1 did. A later CLI may need more again; the workflow installs the current CLI, so a denial
   after an upgrade is the expected signal to re-test.
4. **The upstream is unchanged.** Its owners have been contacted (T-28); the endpoints in
   `docs/findings-baseline.md` remain present at the pinned commit.
5. **Two sources of AWS security guidance were unavailable** when this model was written: an internal
   recommendation search returned an access error, and a governance search returned no results for
   this domain. Mitigations were grounded in public AWS documentation instead.
6. **A-03 is the service's statement**, not verified here.
