"""Tests for the security controls that docs/threat-model.md claims.

Each test names the threat (T-nn) or invariant (In) it backs, so a failure
points at the entry in the threat model whose control has stopped holding.

Offline. No AWS account, no network. The shell-script tests put a fake `aws`
on PATH that answers from canned data and records every call it receives.

Run:  python3 -m unittest discover -s tests -v
Needs PyYAML (pre-commit already depends on it).
"""

import json
import os
import pathlib
import re
import stat
import subprocess
import tempfile
import textwrap
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
INFRA = ROOT / "infra"
WORKFLOW = INFRA / "github-actions" / "workflows" / "cloud-modernization.yml"
PROJECT_TAG = "code-to-cloud-secure-modernization"


# --------------------------------------------------------------------------- helpers


class _CfnLoader(yaml.SafeLoader):
    """SafeLoader that turns CloudFormation short-form intrinsics into dicts."""


def _intrinsic(loader, tag_suffix, node):
    name = "Ref" if tag_suffix == "Ref" else "Fn::" + tag_suffix
    if isinstance(node, yaml.ScalarNode):
        value = loader.construct_scalar(node)
    elif isinstance(node, yaml.SequenceNode):
        value = loader.construct_sequence(node, deep=True)
    else:
        value = loader.construct_mapping(node, deep=True)
    return {name: value}


_CfnLoader.add_multi_constructor("!", _intrinsic)


def load_template(name):
    with open(INFRA / name, encoding="utf-8") as fh:
        return yaml.load(fh, Loader=_CfnLoader)  # nosec B506 - _CfnLoader subclasses yaml.SafeLoader


def resources(template, rtype=None):
    out = {}
    for logical, res in (template.get("Resources") or {}).items():
        if rtype is None or res.get("Type") == rtype:
            out[logical] = res
    return out


def as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def load_workflow():
    with open(WORKFLOW, encoding="utf-8") as fh:
        doc = yaml.safe_load(fh)
    # YAML 1.1 reads the bare key `on` as the boolean True.
    if True in doc and "on" not in doc:
        doc["on"] = doc.pop(True)
    return doc


FAKE_AWS = r"""#!/usr/bin/env bash
# Fake aws CLI for tests. Answers from $FAKE_AWS_DIR and logs every call.
echo "$*" >> "$FAKE_AWS_DIR/calls.log"
d="$FAKE_AWS_DIR"
case "$1 $2" in
  "sts get-caller-identity")
    case "$*" in
      *"--query Account"*) cat "$d/account" ;;
      *) echo "arn:aws:sts::$(cat "$d/account"):assumed-role/test/session" ;;
    esac ;;
  "configure get") cat "$d/region" 2>/dev/null || true ;;
  "organizations describe-organization") exit 255 ;;
  "cloudformation describe-stacks")
    if [[ "$*" == *"Tags[?Key=="* ]]; then cat "$d/tagged-stacks" 2>/dev/null || true
    else
      stack=""; prev=""
      for a in "$@"; do [ "$prev" = "--stack-name" ] && stack="$a"; prev="$a"; done
      if [ -f "$d/stack-$stack.json" ]; then cat "$d/stack-$stack.json"; else exit 255; fi
    fi ;;
  "cloudformation deploy") echo "DEPLOYED" >> "$d/deployed" ;;
  "cloudformation describe-stack-resource")
    logical=""; prev=""
    for a in "$@"; do [ "$prev" = "--logical-resource-id" ] && logical="$a"; prev="$a"; done
    cat "$d/resource-$logical" 2>/dev/null || echo None ;;
  *) exit 0 ;;
esac
"""


class FakeAws:
    """A temp directory with a fake `aws` first on PATH."""

    def __init__(self, account="123456789012", region="us-east-1"):
        self.dir = pathlib.Path(tempfile.mkdtemp(prefix="fake-aws-"))
        (self.dir / "account").write_text(account)
        (self.dir / "region").write_text(region)
        aws = self.dir / "bin" / "aws"
        aws.parent.mkdir()
        aws.write_text(FAKE_AWS)
        aws.chmod(aws.stat().st_mode | stat.S_IEXEC)

    def env(self, **extra):
        env = {
            "PATH": f"{self.dir / 'bin'}:{os.environ['PATH']}",
            "HOME": str(self.dir),
            "FAKE_AWS_DIR": str(self.dir),
            "AWS_REGION": (self.dir / "region").read_text(),
        }
        env.update(extra)
        return env

    def calls(self):
        log = self.dir / "calls.log"
        return log.read_text().splitlines() if log.exists() else []


def run_script(path, env, *args, stdin=""):
    return subprocess.run(
        ["bash", str(path), *args],
        env=env, input=stdin, capture_output=True, text=True, timeout=60, check=False,
    )


def guard_with_allowlist(tmp, accounts):
    """A copy of infra/guard.sh with its in-file allowlist set, as a reader would edit it."""
    src = (INFRA / "guard.sh").read_text()
    edited, n = re.subn(r'^ALLOWED_ACCOUNTS=""$', f'ALLOWED_ACCOUNTS="{accounts}"', src, flags=re.M)
    assert n == 1, "guard.sh no longer has a single in-file ALLOWED_ACCOUNTS line"
    path = pathlib.Path(tmp) / "guard.sh"
    path.write_text(edited)
    return path


# --------------------------------------------------------------------------- the sandbox stack


class LegacyStack(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.t = load_template("legacy-stack.yaml")
        cls.res = cls.t["Resources"]

    def _all_ingress(self):
        for logical, res in resources(self.t, "AWS::EC2::SecurityGroup").items():
            for rule in as_list(res["Properties"].get("SecurityGroupIngress")):
                yield logical, rule
        for logical, res in resources(self.t, "AWS::EC2::SecurityGroupIngress").items():
            yield logical, res["Properties"]

    def test_T01_I1_no_ingress_from_anywhere(self):
        for logical, rule in self._all_ingress():
            self.assertNotIn(rule.get("CidrIp"), ("0.0.0.0/0",), logical)
            self.assertNotIn(rule.get("CidrIpv6"), ("::/0",), logical)

    def test_T01_I1_exposure_defaults_to_private(self):
        self.assertEqual(self.t["Parameters"]["NetworkExposure"]["Default"], "private")

    def test_T01_the_only_cidr_ingress_is_the_conditional_presenter_rule(self):
        cidr_rules = [(l, r) for l, r in self._all_ingress() if "CidrIp" in r]
        self.assertEqual([l for l, _ in cidr_rules], ["AlbSecurityGroup"])
        self.assertEqual(cidr_rules[0][1]["CidrIp"], {"Ref": "PresenterCidr"})
        self.assertEqual(self.res["AlbSecurityGroup"].get("Condition"), "IsEdge")

    def test_T01_presenter_cidr_rules_refuse_open_and_placeholder(self):
        asserts = json.dumps(self.t["Rules"]["PresenterCidrRequiredForEdge"])
        self.assertIn("0.0.0.0/0", asserts)
        self.assertIn("203.0.113.5/32", asserts)

    def test_T01_application_has_no_ingress_except_from_the_load_balancer(self):
        app = self.res["AppSecurityGroup"]["Properties"]
        self.assertNotIn("SecurityGroupIngress", app)
        ingress = [r for r in resources(self.t, "AWS::EC2::SecurityGroupIngress").values()
                   if r["Properties"]["GroupId"] == {"Ref": "AppSecurityGroup"}]
        self.assertEqual(len(ingress), 1)
        self.assertEqual(ingress[0]["Properties"]["SourceSecurityGroupId"], {"Ref": "AlbSecurityGroup"})

    def test_T17_application_egress_is_https_and_mysql_to_the_database_only(self):
        inline = as_list(self.res["AppSecurityGroup"]["Properties"]["SecurityGroupEgress"])
        self.assertEqual(len(inline), 1)
        self.assertEqual((inline[0]["IpProtocol"], inline[0]["FromPort"], inline[0]["ToPort"]), ("tcp", 443, 443))
        extra = [r["Properties"] for r in resources(self.t, "AWS::EC2::SecurityGroupEgress").values()
                 if r["Properties"]["GroupId"] == {"Ref": "AppSecurityGroup"}]
        self.assertEqual(len(extra), 1)
        self.assertEqual((extra[0]["FromPort"], extra[0]["ToPort"]), (3306, 3306))
        self.assertEqual(extra[0]["DestinationSecurityGroupId"], {"Ref": "DbSecurityGroup"})
        for rule in inline + extra:
            self.assertNotEqual(str(rule["IpProtocol"]), "-1")

    def test_T01_database_accepts_mysql_from_the_application_only(self):
        db = self.res["DbSecurityGroup"]["Properties"]
        ingress = as_list(db["SecurityGroupIngress"])
        self.assertEqual(len(ingress), 1)
        self.assertEqual(ingress[0]["SourceSecurityGroupId"], {"Ref": "AppSecurityGroup"})
        self.assertNotIn("CidrIp", ingress[0])

    def test_T01_application_subnet_is_private(self):
        sub = self.res["AppSubnet"]["Properties"]
        self.assertFalse(sub["MapPublicIpOnLaunch"])
        assoc = [r["Properties"] for r in resources(self.t, "AWS::EC2::SubnetRouteTableAssociation").values()
                 if r["Properties"]["SubnetId"] == {"Ref": "AppSubnet"}]
        self.assertEqual([a["RouteTableId"] for a in assoc], [{"Ref": "PrivateRouteTable"}])

    def test_T01_imdsv2_required_with_hop_limit_one(self):
        md = self.res["AppInstance"]["Properties"]["MetadataOptions"]
        self.assertEqual(md["HttpTokens"], "required")
        self.assertEqual(md["HttpPutResponseHopLimit"], 1)

    def test_T19_storage_is_encrypted(self):
        ebs = self.res["AppInstance"]["Properties"]["BlockDeviceMappings"][0]["Ebs"]
        self.assertTrue(ebs["Encrypted"])
        self.assertTrue(self.res["AuroraCluster"]["Properties"]["StorageEncrypted"])
        for logical in ("FlowLogGroup", "AppLogGroup"):
            self.assertIn("KmsKeyId", self.res[logical]["Properties"], logical)

    def test_T08_no_database_password_in_the_template(self):
        cluster = self.res["AuroraCluster"]["Properties"]
        self.assertTrue(cluster["ManageMasterUserPassword"])
        self.assertNotIn("MasterUserPassword", cluster)
        self.assertFalse(self.res["AuroraInstance"]["Properties"]["PubliclyAccessible"])

    def test_T21_buckets_block_public_access_and_refuse_plain_http(self):
        policies = {p["Properties"]["Bucket"]["Ref"]: p["Properties"]["PolicyDocument"]
                    for p in resources(self.t, "AWS::S3::BucketPolicy").values()}
        for logical in ("LogBucket", "ContextBucket"):
            pab = self.res[logical]["Properties"]["PublicAccessBlockConfiguration"]
            self.assertTrue(all(pab[k] for k in ("BlockPublicAcls", "BlockPublicPolicy",
                                                 "IgnorePublicAcls", "RestrictPublicBuckets")), logical)
            denies = [s for s in policies[logical]["Statement"]
                      if s["Effect"] == "Deny" and s.get("Condition", {}).get("Bool", {}).get("aws:SecureTransport") == "false"]
            self.assertEqual(len(denies), 1, logical)

    def test_T22_access_log_delivery_is_granted_and_scoped(self):
        stmts = resources(self.t, "AWS::S3::BucketPolicy")["LogBucketPolicy"]["Properties"]["PolicyDocument"]["Statement"]
        grant = [s for s in stmts if s.get("Principal") == {"Service": "logging.s3.amazonaws.com"}]
        self.assertEqual(len(grant), 1)
        self.assertEqual(grant[0]["Action"], "s3:PutObject")
        self.assertIn("aws:SourceArn", grant[0]["Condition"]["ArnLike"])
        self.assertIn("aws:SourceAccount", grant[0]["Condition"]["StringEquals"])

    def test_T10_database_has_deletion_protection(self):
        self.assertIs(self.res["AuroraCluster"]["Properties"]["DeletionProtection"], True)

    def test_T22_log_bucket_logs_itself_and_the_loop_expires(self):
        bucket = self.res["LogBucket"]["Properties"]
        self.assertNotIn("DestinationBucketName", bucket["LoggingConfiguration"])  # itself
        prefix = bucket["LoggingConfiguration"]["LogFilePrefix"]
        rules = [r for r in bucket["LifecycleConfiguration"]["Rules"]
                 if r["Status"] == "Enabled" and r.get("Prefix") == prefix]
        self.assertEqual(len(rules), 1)
        self.assertLessEqual(rules[0]["ExpirationInDays"], 30)
        self.assertIn("NoncurrentVersionExpiration", rules[0])  # the bucket is versioned
        stmts = resources(self.t, "AWS::S3::BucketPolicy")["LogBucketPolicy"]["Properties"]["PolicyDocument"]["Statement"]
        grant = [s for s in stmts if s.get("Principal") == {"Service": "logging.s3.amazonaws.com"}][0]
        self.assertIn({"Fn::Sub": "${LogBucket.Arn}/" + prefix + "*"}, grant["Resource"])

    def test_T03_application_role_is_least_privilege(self):
        role = self.res["AppRole"]["Properties"]
        managed = [m["Fn::Sub"] for m in role["ManagedPolicyArns"]]
        self.assertEqual(managed, ["arn:${AWS::Partition}:iam::aws:policy/AmazonSSMManagedInstanceCore"])
        stmts = role["Policies"][0]["PolicyDocument"]["Statement"]
        actions = sorted(a for s in stmts for a in as_list(s["Action"]))
        self.assertEqual(actions, ["logs:CreateLogStream", "logs:PutLogEvents", "secretsmanager:GetSecretValue"])
        for s in stmts:
            self.assertNotEqual(s["Resource"], "*")

    def test_T07_I2_acknowledgement_is_required(self):
        self.assertEqual(self.t["Parameters"]["AcknowledgeVulnerableApp"]["Default"], "")
        self.assertIn("I-UNDERSTAND-THIS-DEPLOYS-VULNERABLE-CODE",
                      json.dumps(self.t["Rules"]["AcknowledgementRequired"]))

    def test_T14_budget_alerts_exist(self):
        self.assertEqual(len(resources(self.t, "AWS::Budgets::Budget")), 1)

    def test_T16_sandbox_service_roles_trust_only_this_account(self):
        for logical, arn in (("FlowLogRole", ":vpc-flow-log/*"), ("RdsMonitoringRole", ":db:*")):
            for stmt in self.res[logical]["Properties"]["AssumeRolePolicyDocument"]["Statement"]:
                cond = stmt.get("Condition", {})
                self.assertEqual(cond.get("StringEquals", {}).get("aws:SourceAccount"), {"Ref": "AWS::AccountId"}, logical)
                source = cond.get("ArnLike", {}).get("aws:SourceArn", {}).get("Fn::Sub", "")
                self.assertTrue(source.endswith("${AWS::AccountId}" + arn), logical)

    def test_T22_context_bucket_versions_and_access_logs_expire(self):
        rules = self.res["ContextBucket"]["Properties"]["LifecycleConfiguration"]["Rules"]
        enabled = [r for r in rules if r["Status"] == "Enabled"]
        self.assertTrue(any("NoncurrentVersionExpiration" in r for r in enabled))
        self.assertFalse(any("ExpirationInDays" in r for r in rules))  # AWS Continuum reads current objects
        prefix = self.res["ContextBucket"]["Properties"]["LoggingConfiguration"]["LogFilePrefix"]
        logs = [r for r in self.res["LogBucket"]["Properties"]["LifecycleConfiguration"]["Rules"]
                if r["Status"] == "Enabled" and r.get("Prefix") == prefix]
        self.assertEqual(len(logs), 1)
        self.assertIn("ExpirationInDays", logs[0])

    def test_T22_edge_load_balancer_logs_to_the_log_bucket(self):
        alb = self.res["Alb"]
        attrs = {a["Key"]: a["Value"] for a in alb["Properties"]["LoadBalancerAttributes"]}
        self.assertEqual(attrs["access_logs.s3.enabled"], "true")
        self.assertEqual(attrs["access_logs.s3.bucket"], {"Ref": "LogBucket"})
        self.assertIn("LogBucketPolicy", as_list(alb.get("DependsOn")))  # the grant exists first
        stmts = self.res["LogBucketPolicy"]["Properties"]["PolicyDocument"]["Statement"]
        grant = [s for s in stmts if s.get("Principal") == {"Service": "logdelivery.elasticloadbalancing.amazonaws.com"}]
        self.assertEqual(len(grant), 1)
        self.assertEqual(grant[0]["Resource"], {"Fn::Sub": "${LogBucket.Arn}/" + attrs["access_logs.s3.prefix"] + "/AWSLogs/${AWS::AccountId}/*"})
        rules = [r for r in self.res["LogBucket"]["Properties"]["LifecycleConfiguration"]["Rules"]
                 if r["Status"] == "Enabled" and r.get("Prefix") == attrs["access_logs.s3.prefix"] + "/"]
        self.assertEqual(len(rules), 1)

    def test_T10_alarms_and_database_events_reach_the_alert_email(self):
        topic = self.res["AlertTopic"]["Properties"]
        self.assertEqual(topic["Subscription"], [{"Protocol": "email", "Endpoint": {"Ref": "AlertEmail"}}])
        self.assertEqual(topic["KmsMasterKeyId"], {"Ref": "AlertKey"})
        alarms = {a["Properties"]["MetricName"]: a["Properties"] for a in resources(self.t, "AWS::CloudWatch::Alarm").values()}
        self.assertEqual(alarms["StatusCheckFailed"]["Dimensions"], [{"Name": "InstanceId", "Value": {"Ref": "AppInstance"}}])
        self.assertIn("CPUUtilization", alarms)
        for props in alarms.values():
            self.assertEqual(props["AlarmActions"], [{"Ref": "AlertTopic"}])
        sub = self.res["DbEventSubscription"]["Properties"]
        self.assertEqual((sub["SnsTopicArn"], sub["SourceIds"], sub["Enabled"]),
                         ({"Ref": "AlertTopic"}, [{"Ref": "AuroraCluster"}], True))
        publishers = set()
        for stmt in self.res["AlertTopicPolicy"]["Properties"]["PolicyDocument"]["Statement"]:
            self.assertEqual(stmt["Condition"]["StringEquals"]["aws:SourceAccount"], {"Ref": "AWS::AccountId"})
            self.assertIn("aws:SourceArn", stmt["Condition"]["ArnLike"])
            publishers.add(stmt["Principal"]["Service"])
        self.assertEqual(publishers, {"cloudwatch.amazonaws.com", "events.rds.amazonaws.com"})
        key = [s for s in self.res["AlertKey"]["Properties"]["KeyPolicy"]["Statement"] if s["Sid"] == "AllowAlertPublishers"]
        self.assertEqual(sorted(key[0]["Principal"]["Service"]), sorted(publishers))


class OtherTemplates(unittest.TestCase):
    def test_T16_collector_role_is_scoped_to_one_environment(self):
        t = load_template("collector-access.yaml")
        stmt = t["Resources"]["CollectorDataAccessRole"]["Properties"]["AssumeRolePolicyDocument"]["Statement"][0]
        self.assertEqual(stmt["Principal"], {"Service": "continuum.amazonaws.com"})
        self.assertIn("aws:SourceAccount", stmt["Condition"]["StringEquals"])
        self.assertIn("environments/${EnvironmentId}", json.dumps(stmt["Condition"]["ArnLike"]["aws:SourceArn"]))

    def test_T07_agent_space_requires_acknowledgement(self):
        t = load_template("agent-space.yaml")
        self.assertIn("I-UNDERSTAND-THIS-DEPLOYS-VULNERABLE-CODE", json.dumps(t["Rules"]))

    def test_T02_ci_role_trust_is_one_repository_and_one_ref(self):
        t = load_template("github-oidc-role.yaml")
        stmt = t["Resources"]["TransformCustomCiRole"]["Properties"]["AssumeRolePolicyDocument"]["Statement"][0]
        cond = stmt["Condition"]["StringEquals"]
        self.assertEqual(cond["token.actions.githubusercontent.com:aud"], "sts.amazonaws.com")
        sub = json.dumps(cond["token.actions.githubusercontent.com:sub"])
        self.assertNotIn("*", sub)
        self.assertIn(":ref:${GitHubRef}", sub)
        self.assertNotIn("StringLike", stmt["Condition"])

    def test_T02_ci_role_ref_parameter_refuses_wildcards(self):
        t = load_template("github-oidc-role.yaml")
        self.assertNotIn("*", t["Parameters"]["GitHubRef"]["AllowedPattern"])

    def test_T18_ci_role_grants_only_what_the_cli_uses(self):
        t = load_template("github-oidc-role.yaml")
        stmts = t["Resources"]["TransformCustomCiRole"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"]
        actions = sorted(a for s in stmts for a in as_list(s["Action"]))
        self.assertEqual(actions, sorted([
            "iam:CreateServiceLinkedRole",
            "transform-custom:ConverseStream",
            "transform-custom:ListTransformationPackageMetadata",
            "transform-custom:ExecuteTransformation",
        ]))
        # Only actions with no resource types in the Service Authorization Reference sit on '*'.
        no_resource_types = {"transform-custom:ConverseStream", "transform-custom:ListTransformationPackageMetadata"}
        for s in stmts:
            if "*" in as_list(s["Resource"]):
                self.assertLessEqual(set(as_list(s["Action"])), no_resource_types, s.get("Sid"))
        execute = [s for s in stmts if "transform-custom:ExecuteTransformation" in as_list(s["Action"])][0]
        prefix = "arn:${AWS::Partition}:transform-custom:${AWS::Region}:${AWS::AccountId}:package/"
        self.assertEqual(sorted(r["Fn::Sub"] for r in as_list(execute["Resource"])),
                         [prefix + "AWS/java-aws-sdk-v1-to-v2", prefix + "AWS/spring-boot-version-upgrade"])
        slr = [s for s in stmts if "iam:CreateServiceLinkedRole" in as_list(s["Action"])][0]
        self.assertEqual(slr["Condition"]["StringEquals"]["iam:AWSServiceName"], "transform-custom.amazonaws.com")


# --------------------------------------------------------------------------- the CI workflow


class Workflow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.w = load_workflow()
        cls.jobs = cls.w["jobs"]

    def test_T23_manual_dispatch_is_the_only_trigger(self):
        self.assertEqual(list(self.w["on"].keys()), ["workflow_dispatch"])

    def test_T20_default_token_is_read_only(self):
        self.assertEqual(self.w["permissions"], {"contents": "read"})

    def test_T20_the_agent_job_cannot_write_to_the_repository(self):
        perms = self.jobs["modernize"]["permissions"]
        self.assertEqual(perms, {"id-token": "write", "contents": "read"})
        for step in self.jobs["modernize"]["steps"]:
            if str(step.get("uses", "")).startswith("actions/checkout@"):
                self.assertIs(step["with"]["persist-credentials"], False)

    def test_T20_the_writing_job_runs_no_agent_and_holds_no_aws_credentials(self):
        job = self.jobs["publish"]
        text = json.dumps(job)
        self.assertNotIn("configure-aws-credentials", text)
        for step in job["steps"]:
            # atx invoked as a command, at the start of a line or after ; && ||
            self.assertNotRegex(step.get("run", ""), r"(?m)(^|[;&|]\s*)\s*atx\s", step.get("name"))
        self.assertNotIn("id-token", json.dumps(job.get("permissions", {})))
        for step in job["steps"]:
            if str(step.get("uses", "")).startswith("actions/checkout@"):
                self.assertIs(step["with"]["persist-credentials"], False)

    def test_T24_every_action_is_pinned_to_a_full_commit(self):
        for name, job in self.jobs.items():
            for step in job["steps"]:
                if "uses" in step:
                    self.assertRegex(step["uses"], r"^[\w.-]+/[\w.-]+@[0-9a-f]{40}$", f"{name}: {step['uses']}")

    def test_T25_inputs_never_reach_a_shell_as_template_expressions(self):
        for name, job in self.jobs.items():
            for step in job["steps"]:
                self.assertNotRegex(step.get("run", ""), r"\$\{\{\s*(inputs|github\.event)\.",
                                    f"{name}: {step.get('name')}")

    def test_T24_grype_is_verified_against_a_pinned_digest(self):
        self.assertRegex(self.w["env"]["GRYPE_SHA256"], r"^[0-9a-f]{64}$")
        step = [s for s in self.jobs["modernize"]["steps"] if s.get("name") == "Install grype"][0]
        self.assertIn("sha256sum -c", step["run"])
        self.assertNotIn("install.sh", step["run"])

    def test_T26_worklogs_are_redacted_before_upload(self):
        steps = self.jobs["modernize"]["steps"]
        names = [s.get("name") for s in steps]
        collect = steps[names.index("Collect the worklogs")]
        self.assertLess(names.index("Collect the worklogs"), names.index("Upload evidence"))
        for v in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
            self.assertIn(v, collect["run"])

    def test_T26_redaction_removes_credentials_that_need_escaping(self):
        run = [s for s in self.jobs["modernize"]["steps"] if s.get("name") == "Collect the worklogs"][0]["run"]
        start = run.index("<<'PY'\n") + len("<<'PY'\n")
        code = run[start:run.index("\nPY\n", start)]
        with tempfile.TemporaryDirectory() as d:
            secret = "IQoJb3JpZ2luX2VjE+/a.b|c&d\\x=="  # pragma: allowlist secret (fake token for the redaction test)  # nosec B105
            log = pathlib.Path(d, "sub", "w.log")
            log.parent.mkdir()
            log.write_text(f"AWS_SESSION_TOKEN={secret}\n")
            env = dict(os.environ, AWS_SESSION_TOKEN=secret, AWS_ACCESS_KEY_ID="", AWS_SECRET_ACCESS_KEY="")  # nosec B106 - deliberately empty for the redaction test
            subprocess.run(["python3", "-c", code, d], env=env, check=True, timeout=30)
            self.assertNotIn(secret, log.read_text())

    def test_T18_session_lasts_as_long_as_the_job(self):
        step = [s for s in self.jobs["modernize"]["steps"]
                if str(s.get("uses", "")).startswith("aws-actions/configure-aws-credentials@")][0]
        role = load_template("github-oidc-role.yaml")["Resources"]["TransformCustomCiRole"]["Properties"]
        self.assertEqual(step["with"]["role-duration-seconds"], role["MaxSessionDuration"])
        self.assertGreaterEqual(role["MaxSessionDuration"], self.jobs["modernize"]["timeout-minutes"] * 60)


# --------------------------------------------------------------------------- the scripts


class Guard(unittest.TestCase):
    def test_T07_I2_refuses_with_the_shipped_empty_allowlist(self):
        fake = FakeAws()
        r = run_script(INFRA / "guard.sh", fake.env(ACKNOWLEDGE_VULNERABLE_APP="I-UNDERSTAND-THIS-DEPLOYS-VULNERABLE-CODE"))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("REFUSING TO DEPLOY", r.stdout)

    def test_T07_I2_an_exported_variable_cannot_approve_an_account(self):
        fake = FakeAws()
        r = run_script(INFRA / "guard.sh", fake.env(
            ALLOWED_ACCOUNTS="123456789012",
            ACKNOWLEDGE_VULNERABLE_APP="I-UNDERSTAND-THIS-DEPLOYS-VULNERABLE-CODE"))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("not in the allowlist", r.stdout)

    def test_T07_passes_an_approved_account_in_a_supported_region(self):
        fake = FakeAws()
        with tempfile.TemporaryDirectory() as tmp:
            r = run_script(guard_with_allowlist(tmp, "123456789012"),
                           fake.env(ACKNOWLEDGE_VULNERABLE_APP="I-UNDERSTAND-THIS-DEPLOYS-VULNERABLE-CODE"))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_T15_refuses_an_unsupported_region(self):
        fake = FakeAws(region="eu-west-1")
        with tempfile.TemporaryDirectory() as tmp:
            r = run_script(guard_with_allowlist(tmp, "123456789012"),
                           fake.env(ACKNOWLEDGE_VULNERABLE_APP="I-UNDERSTAND-THIS-DEPLOYS-VULNERABLE-CODE"))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("not supported", r.stdout)

    def test_T07_refuses_without_the_acknowledgement(self):
        fake = FakeAws()
        with tempfile.TemporaryDirectory() as tmp:
            r = run_script(guard_with_allowlist(tmp, "123456789012"), fake.env())
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("ACKNOWLEDGE_VULNERABLE_APP", r.stdout)


class Deploy(unittest.TestCase):
    def test_T07_nothing_is_deployed_when_the_guard_refuses(self):
        fake = FakeAws()
        r = run_script(INFRA / "deploy.sh", fake.env(
            ALERT_EMAIL="owner@example.com",
            ACKNOWLEDGE_VULNERABLE_APP="I-UNDERSTAND-THIS-DEPLOYS-VULNERABLE-CODE"))
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse((fake.dir / "deployed").exists())
        self.assertFalse(any(c.startswith("cloudformation deploy") for c in fake.calls()))

    def test_I5_a_deploy_carries_the_ttl_and_project_tags(self):
        fake = FakeAws()
        (fake.dir / "stack-c2c-sandbox.json").write_text("[]")
        with tempfile.TemporaryDirectory() as tmp:
            tmp = pathlib.Path(tmp)
            for f in ("deploy.sh", "legacy-stack.yaml"):
                (tmp / f).write_text((INFRA / f).read_text())
            guard_with_allowlist(tmp, "123456789012")
            r = run_script(tmp / "deploy.sh", fake.env(
                ALERT_EMAIL="owner@example.com", TTL_HOURS="6",
                ACKNOWLEDGE_VULNERABLE_APP="I-UNDERSTAND-THIS-DEPLOYS-VULNERABLE-CODE"))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        deploy = [c for c in fake.calls() if c.startswith("cloudformation deploy")]
        self.assertEqual(len(deploy), 1)
        for tag in ("TTLHours=6", f"Project={PROJECT_TAG}", "ContainsVulnerableCode=true"):
            self.assertIn(tag, deploy[0])
        self.assertIn("NetworkExposure=private", deploy[0])

    def test_T01_edge_mode_needs_an_explicit_presenter_address(self):
        fake = FakeAws()
        r = run_script(INFRA / "deploy.sh", fake.env(
            ALERT_EMAIL="owner@example.com", NETWORK_EXPOSURE="edge-allowlist"))
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse((fake.dir / "deployed").exists())


class TtlCheck(unittest.TestCase):
    def _stack(self, fake, name, hours_ago, ttl):
        import datetime
        created = (datetime.datetime.now(datetime.timezone.utc)
                   - datetime.timedelta(hours=hours_ago)).isoformat()
        tags = [{"Key": "Project", "Value": PROJECT_TAG}]
        if ttl is not None:
            tags.append({"Key": "TTLHours", "Value": str(ttl)})
        (fake.dir / f"stack-{name}.json").write_text(json.dumps({"C": created, "S": "CREATE_COMPLETE", "T": tags}))

    def test_I5_T10_finds_stacks_by_tag_and_reports_an_overdue_one(self):
        fake = FakeAws()
        (fake.dir / "tagged-stacks").write_text("any-name-the-reader-chose\tsecond\n")
        self._stack(fake, "any-name-the-reader-chose", hours_ago=10, ttl=8)
        self._stack(fake, "second", hours_ago=1, ttl=8)
        r = run_script(INFRA / "ttl-check.sh", fake.env())
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertRegex(r.stdout, r"OVERDUE.*any-name-the-reader-chose")
        self.assertRegex(r.stdout, r"OK.*second")

    def test_I5_an_untagged_ttl_is_reported_not_ignored(self):
        fake = FakeAws()
        (fake.dir / "tagged-stacks").write_text("no-ttl\n")
        self._stack(fake, "no-ttl", hours_ago=1, ttl=None)
        r = run_script(INFRA / "ttl-check.sh", fake.env())
        self.assertEqual(r.returncode, 1)
        self.assertIn("UNTAGGED", r.stdout)

    def test_I5_says_plainly_when_it_found_nothing(self):
        fake = FakeAws()
        r = run_script(INFRA / "ttl-check.sh", fake.env())
        self.assertEqual(r.returncode, 0)
        self.assertIn("No stacks tagged", r.stdout)


class Teardown(unittest.TestCase):
    def test_T10_teardown_lifts_deletion_protection_on_its_own_cluster_before_deleting(self):
        fake = FakeAws()
        (fake.dir / "stack-c2c-sandbox.json").write_text('{"Stacks": [{"StackName": "c2c-sandbox"}]}')
        (fake.dir / "resource-AuroraCluster").write_text("c2c-sandbox-auroracluster-abc123")
        r = subprocess.run(["bash", str(INFRA / "teardown.sh"), "c2c-sandbox"], input="c2c-sandbox\n",
                           env=fake.env(), capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        calls = fake.calls()
        lift = [i for i, c in enumerate(calls) if c.startswith("rds modify-db-cluster")]
        delete = [i for i, c in enumerate(calls) if c.startswith("cloudformation delete-stack")]
        self.assertEqual(len(lift), 1, calls)
        self.assertIn("--db-cluster-identifier c2c-sandbox-auroracluster-abc123", calls[lift[0]])
        self.assertIn("--no-deletion-protection", calls[lift[0]])
        self.assertLess(lift[0], delete[0])

    def test_T10_teardown_does_nothing_without_the_typed_confirmation(self):
        fake = FakeAws()
        (fake.dir / "stack-c2c-sandbox.json").write_text('{"Stacks": [{"StackName": "c2c-sandbox"}]}')
        (fake.dir / "resource-AuroraCluster").write_text("c2c-sandbox-auroracluster-abc123")
        r = subprocess.run(["bash", str(INFRA / "teardown.sh"), "c2c-sandbox"], input="no\n",
                           env=fake.env(), capture_output=True, text=True, timeout=30)
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse([c for c in fake.calls() if c.startswith(("rds modify-db-cluster", "cloudformation delete-stack"))])

    def test_T14_tells_the_reader_the_continuum_environment_keeps_billing(self):
        text = (INFRA / "teardown.sh").read_text()
        for needle in ("delete-environment", "delete-collector", "delete-integration", "P1D"):
            self.assertIn(needle, text)


# --------------------------------------------------------------------------- what is published


class Published(unittest.TestCase):
    PINNED = "2ed240ac1740a49d936a596b71b54c3019e19e34"  # pragma: allowlist secret (git commit SHA)

    def test_T06_the_fetch_is_pinned_and_verified(self):
        text = (ROOT / "legacy-app" / "fetch.sh").read_text()
        self.assertIn(f'PINNED_COMMIT="{self.PINNED}"', text)
        self.assertIn('"$ACTUAL" != "$PINNED_COMMIT"', text)

    def test_T27_no_upstream_application_source_is_vendored(self):
        tracked = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True).stdout
        self.assertNotRegex(tracked, r"(^|/)MonoToMicroLegacy/src/", "application source is vendored")
        self.assertNotRegex(tracked, r"\.(jar|war|class)$")

    def test_published_the_upstream_is_not_described_as_deliberately_vulnerable(self):
        for f in ROOT.rglob("*"):
            if f.is_file() and f.suffix in (".md", ".yaml", ".yml", ".sh") and "tests" not in f.parts:
                for n, line in enumerate(f.read_text(errors="replace").splitlines(), 1):
                    self.assertNotRegex(line, r"(?i)deliberately[- ]vulnerable|exploitable by design|planted vulnerab",
                                        f"{f.relative_to(ROOT)}:{n}")

    def test_published_every_resource_the_templates_create_is_listed(self):
        inventory = (ROOT / "docs" / "resources.md").read_text()
        for f in sorted(INFRA.glob("*.yaml")):
            self.assertIn(f"## `infra/{f.name}`", inventory)
            for logical, res in resources(load_template(f.name)).items():
                self.assertIn(f"| `{logical}` | `{res['Type']}` |", inventory, f"{f.name}: {logical}")

    def test_published_the_upstream_licence_split_is_stated(self):
        tpl = (ROOT / "THIRD-PARTY-LICENSES").read_text()
        self.assertIn("CC-BY-SA-4.0", tpl)
        self.assertIn("MIT-0", tpl)

    def test_T08_I4_no_real_account_ids(self):
        allowed = {"123456789012", "111122223333"}
        for f in ROOT.rglob("*"):
            if f.is_file() and ".git" not in f.parts and f.suffix not in (".patch",):
                for m in re.finditer(r"(?<![0-9A-Za-z])[0-9]{12}(?![0-9A-Za-z])", f.read_text(errors="replace")):
                    self.assertIn(m.group(0), allowed, f"{f.relative_to(ROOT)}: {m.group(0)}")


if __name__ == "__main__":
    unittest.main()
