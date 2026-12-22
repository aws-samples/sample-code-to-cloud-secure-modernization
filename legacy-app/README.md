# Legacy application under test

**There is no application source in this directory, by design.** Run `./fetch.sh` to clone it.

## What gets fetched

`aws-samples/unishop-monolith-to-microservices`, pinned at commit `2ed240a`. Its sample code is
licensed MIT-0 (`LICENSE-SAMPLECODE`) and its documentation CC-BY-SA-4.0 (`LICENSE`); see
`LICENSE-SUMMARY` upstream.

The application under test is the `MonoToMicroLegacy/` directory of that repository: a Spring Boot
monolith with six REST controllers, a MyBatis data layer and a MySQL backend, deployed to EC2 by the
CloudFormation template that ships alongside it.

## Why it was chosen

| | |
|---|---|
| Genuinely end-of-life | Java source level 8, Spring Boot 2.1.0/2.1.6, running on Corretto 11 |
| Real exploitable flaws, already present | All routes opened via `permitAll()` despite `@EnableResourceServer`; plaintext database credentials; devtools packaged into the production jar |
| Real dependency debt | AWS SDK for Java v1, MyBatis 3.2.2, `spring-security-jwt` 1.0.9, `mysql-connector-java` 8.0.11, `javax.mail` 1.4.7, JAXB 2.2.11 |
| Brings its own AWS context | VPC, subnets, EC2, RDS, DMS, S3, IAM, security groups - which the AWS Continuum collector needs in order to build a context graph at all |
| Nothing redistributed | Fetched, not vendored. The code is MIT-0; the documentation is CC-BY-SA-4.0, so no upstream diagram, image or text is reproduced here |

Nothing has been added. Every finding in `docs/findings-baseline.md` is pre-existing upstream. The
upstream is AWS workshop code and does not describe itself as vulnerable; the findings are what the
scans observed.

## Why it is referenced rather than vendored

Three reasons, in `docs/findings-baseline.md` section 5 in full:

1. Open Source guidance says to reference the canonical source rather than inline or bundle it, and
   a fetch manifest is explicitly not distribution.
2. Keeping the outdated dependency manifest out of this repository avoids generating Dependabot
   alerts for dependencies that are pinned at old versions on purpose - and those alerts get bridged
   into SEV-2 tickets against the owning team.
3. A reader scans the same AWS-published application we did and can check our numbers.

## Before you deploy

Read `docs/threat-model.md` first. The short version:

- Dedicated sandbox account, no customer data, not in a production OU.
- No public ingress. Reach the app over SSM port-forwarding, not a public load balancer.
- TTL tag on everything, and run the teardown.
- Skip `ModernizationCloud9.yaml` - Cloud9 is no longer available to new customers.
