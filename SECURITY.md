# Security policy

## The application under test has known issues

This repository measures AWS Continuum and AWS Transform against a legacy AWS sample application,
`aws-samples/unishop-monolith-to-microservices`, fetched at a pinned commit by `legacy-app/fetch.sh`.
That application was published as workshop code and does not describe itself as vulnerable; the
issues recorded here are what the scans observed in it, not something this repository added.

**Do not report those issues here.** They are the subject of the study and are inventoried in
`docs/findings-baseline.md`. The threat model for this repository is `docs/threat-model.md`.

## What IS a security issue here

Report anything that lets this repository harm the account it runs in, the surrounding AWS
Organization, or a third party who clones it:

- A path by which the deployed app is reachable from the internet with default settings
- Any committed credential, real account ID, real ARN, token, internal hostname or customer name
- An IAM policy in `infra/` that is broader than the demo requires
- A missing or bypassable pre-deploy account guard
- Anything that would let the deployment succeed against a production account

## How to report

Internal: contact your-github-user@ or a reviewer@ directly. Do not open a public issue.

## Deployment safety requirements

| | |
|---|---|
| Target account | Dedicated sandbox, no customer data, not in a production OU |
| Public ingress | Disabled by default; never enable a bare public load balancer |
| Credentials | GitHub OIDC only; no long-lived access keys |
| Lifetime | Every resource carries a TTL tag; teardown is a required step, not optional |

## Before this repository is made public

- [ ] Threat model signed off, all open questions closed
- [ ] Open Source review complete (repo renamed with the required `sample-` prefix)
- [ ] Security review complete
- [ ] Full git history audited for secrets and customer identifiers by someone other than the author
- [ ] All screenshots and finding exports confirmed synthetic and redacted
