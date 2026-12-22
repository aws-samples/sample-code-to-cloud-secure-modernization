"""Every path:line citation in docs/threat-model.md must point at what it claims.

A citation that resolves to the wrong line is worse than none: it sends a
reviewer to unrelated code. Every commit that changes a cited file can shift
lines, so each citation is checked against the text the model relies on.

Shorthand `:N` refers to the last full path cited earlier in the same
paragraph, or to the workflow when written as "workflow `:N`".
"""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
MODEL = ROOT / "docs" / "threat-model.md"
WORKFLOW = "infra/github-actions/workflows/cloud-modernization.yml"
LS = "infra/legacy-stack.yaml"

# (path, line) -> text the cited line must contain
EXPECT = {
    (LS, 14): "production-quality", (LS, 41): "NetworkExposure:", (LS, 43): "Default: private",
    (LS, 109): "AcknowledgementRequired:", (LS, 117): "PresenterCidrRequiredForEdge:",
    (LS, 170): "FlowLog:", (LS, 206): "AppSubnet:", (LS, 268): "AppSubnetRta:", (LS, 273): "LogKey:",
    (LS, 355): "LogBucketPolicy:", (LS, 362): "AllowServerAccessLogDelivery",
    (LS, 387): "ContextBucketPolicy:", (LS, 411): "DbSecurityGroup:", (LS, 438): "MasterUsername: admin",
    (LS, 439): "ManageMasterUserPassword: true", (LS, 440): "StorageEncrypted: true",
    (LS, 443): "DeletionProtection: true", (LS, 446): "EnableCloudwatchLogsExports", (LS, 476): "AppSecurityGroup:",
    (LS, 488): "Egress is HTTPS only", (LS, 500): "AppEgressToDb:", (LS, 510): "AppIngressFromAlb:",
    (LS, 531): "AppRole:", (LS, 551): "ReadGeneratedDbSecret", (LS, 571): "HttpTokens: required",
    (LS, 575): "Encrypted: true", (LS, 591): "AlbSecurityGroup:", (LS, 610): "Alb:",
    (LS, 638): "AlbListener:", (LS, 648): "Port: 80",
    (LS, 662): "WebAcl:", (LS, 667): "DefaultAction: {Block: {}}", (LS, 691): "Budget:",
    (LS, 824): "SsmPortForwardCommand:",
    (LS, 158): "vpc-flow-log/*", (LS, 349): "ExpireReplacedVersions", (LS, 471): ":db:*'", (LS, 746): "AlertTopicPolicy:", (LS, 770): "DbEventSubscription:", (LS, 778): "AppStatusCheckAlarm:", (LS, 620): "access_logs.s3.enabled", (LS, 372): "AllowLoadBalancerAccessLogs",
    ("infra/guard.sh", 31): 'ALLOWED_ACCOUNTS=""', ("infra/guard.sh", 53): "account allowlist",
    ("infra/guard.sh", 61): "region", ("infra/guard.sh", 68): "organization management",
    ("infra/guard.sh", 94): "acknowledgement",
    ("infra/deploy.sh", 30): 'bash "$HERE/guard.sh"', ("infra/deploy.sh", 42): "PRESENTER_CIDR",
    ("infra/deploy.sh", 56): "--tags",
    ("infra/ttl-check.sh", 29): "PROJECT_TAG=", ("infra/ttl-check.sh", 92): "No stacks tagged",
    ("infra/teardown.sh", 28): "Type the stack name to confirm", ("infra/teardown.sh", 77): "delete-environment",
    ("infra/collector-access.yaml", 99): "aws:SourceAccount", ("infra/collector-access.yaml", 101): "aws:SourceArn",
    ("infra/collector-access.yaml", 109): "GetCollectorDataAccessAuthorization",
    ("infra/agent-space.yaml", 138): "MustAcknowledge:",
    ("infra/github-oidc-role.yaml", 123): "MaxSessionDuration:", ("infra/github-oidc-role.yaml", 138): ":aud:",
    ("infra/github-oidc-role.yaml", 143): ":sub:", ("infra/github-oidc-role.yaml", 167): "TransformCustomExecute",
    ("infra/github-oidc-role.yaml", 179): "AllowCreateServiceLinkedRole",
    (WORKFLOW, 31): "workflow_dispatch:", (WORKFLOW, 65): "GRYPE_SHA256:", (WORKFLOW, 81): "modernize:",
    (WORKFLOW, 101): "persist-credentials: false", (WORKFLOW, 112): 'case "$LIMIT_MINUTES"',
    (WORKFLOW, 145): "sha256sum -c", (WORKFLOW, 164): "transform-cli.awsstatic.com",
    (WORKFLOW, 182): "role-duration-seconds", (WORKFLOW, 267): "Literal replacement",
    (WORKFLOW, 295): "Bundle the agents", (WORKFLOW, 319): "publish:",
    (WORKFLOW, 354): "merge-base --is-ancestor", (WORKFLOW, 357): "gh auth setup-git",
    ("infra/github-actions/scripts/run-leg.sh", 85): "--limit",
    ("legacy-app/fetch.sh", 14): "PINNED_COMMIT=", ("legacy-app/fetch.sh", 32): '"$ACTUAL" != "$PINNED_COMMIT"',
    ("scripts/wire-agent-space.sh", 24): "guard.sh",
}

FULL = re.compile(r"`((?:[\w.-]+/)+[\w.-]+\.[a-z]+):(\d+)(?:-(\d+))?`")
SHORT = re.compile(r"(workflow )?`:(\d+)(?:-(\d+))?`")
BARE = re.compile(r"`((?:[\w.-]+/)+[\w.-]+\.[a-z]+)`")


def citations():
    last = None
    for lineno, text in enumerate(MODEL.read_text().splitlines(), 1):
        # A paragraph wraps across lines; a blank line or a heading ends it.
        if not text.strip() or text.startswith("#"):
            last = None
            continue
        tokens = sorted([(m.start(), "bare", m) for m in BARE.finditer(text)] +
                        [(m.start(), "full", m) for m in FULL.finditer(text)] +
                        [(m.start(), "short", m) for m in SHORT.finditer(text)], key=lambda t: t[0])
        for _, kind, m in tokens:
            if kind == "bare":
                last = m.group(1)
                continue
            if kind == "full":
                last = m.group(1)
                path, first, end = m.group(1), int(m.group(2)), m.group(3)
            else:
                if m.group(1):
                    last = WORKFLOW
                path = last
                first, end = int(m.group(2)), m.group(3)
                if path is None:
                    yield lineno, None, first, None
                    continue
            for n in ([first] if not end else range(first, int(end) + 1)):
                yield lineno, path, n, (first, end)


class Citations(unittest.TestCase):
    def test_every_citation_resolves_to_the_line_it_claims(self):
        seen = 0
        for model_line, path, n, _ in citations():
            with self.subTest(model_line=model_line, cite=f"{path}:{n}"):
                self.assertIsNotNone(path, f"threat-model.md:{model_line}: shorthand with no preceding path")
                f = ROOT / path
                self.assertTrue(f.is_file(), f"{path} does not exist")
                lines = f.read_text().splitlines()
                self.assertLessEqual(n, len(lines), f"{path} has {len(lines)} lines")
                self.assertTrue(lines[n - 1].strip(), f"{path}:{n} is blank")
                seen += 1
        self.assertGreater(seen, 60)

    def test_every_single_line_citation_is_anchored(self):
        for model_line, path, n, span in citations():
            if path is None or span[1]:
                continue
            with self.subTest(model_line=model_line, cite=f"{path}:{n}"):
                self.assertIn((path, n), EXPECT, f"add an expected anchor for {path}:{n}")
                line = (ROOT / path).read_text().splitlines()[n - 1]
                self.assertIn(EXPECT[(path, n)], line, f"{path}:{n} no longer says what the model cites")


if __name__ == "__main__":
    unittest.main()
