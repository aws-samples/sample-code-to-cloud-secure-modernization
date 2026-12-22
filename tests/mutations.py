"""Prove the control tests are not vacuous.

For each control, copy the tree, remove or weaken the control, and run the
test that claims to guard it. The test must FAIL. A mutation that leaves its
test passing means that test checks nothing, and is reported as SURVIVED.

Run:  python3 tests/mutations.py        (exit 1 if any mutation survives)
"""
import importlib.util, io, pathlib, shutil, subprocess, sys, tempfile, unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent

# (file, text to find, replacement, test that must fail)
MUTATIONS = [
    ("infra/legacy-stack.yaml", "    Default: private\n    AllowedValues: [private, edge-allowlist]",
     "    Default: edge-allowlist\n    AllowedValues: [private, edge-allowlist]",
     "LegacyStack.test_T01_I1_exposure_defaults_to_private"),
    ("infra/legacy-stack.yaml", "          CidrIp: !Ref PresenterCidr", "          CidrIp: 0.0.0.0/0",
     "LegacyStack.test_T01_I1_no_ingress_from_anywhere"),
    ("infra/legacy-stack.yaml", "        HttpTokens: required", "        HttpTokens: optional",
     "LegacyStack.test_T01_imdsv2_required_with_hop_limit_one"),
    ("infra/legacy-stack.yaml", "          IpProtocol: tcp\n          FromPort: 443\n          ToPort: 443",
     "          IpProtocol: '-1'\n          FromPort: 443\n          ToPort: 443",
     "LegacyStack.test_T17_application_egress_is_https_and_mysql_to_the_database_only"),
    ("infra/legacy-stack.yaml", "      StorageEncrypted: true", "      StorageEncrypted: false",
     "LegacyStack.test_T19_storage_is_encrypted"),
    ("infra/legacy-stack.yaml", "              - !Sub '${ContextBucket.Arn}/*'\n            Condition:\n              Bool: {'aws:SecureTransport': 'false'}",
     "              - !Sub '${ContextBucket.Arn}/*'\n            Condition:\n              Bool: {'aws:SecureTransport': 'true'}",
     "LegacyStack.test_T21_buckets_block_public_access_and_refuse_plain_http"),
    ("infra/legacy-stack.yaml", "                Action: secretsmanager:GetSecretValue", "                Action: 'secretsmanager:*'",
     "LegacyStack.test_T03_application_role_is_least_privilege"),
    ("infra/collector-access.yaml", "                'aws:SourceAccount': !Ref 'AWS::AccountId'\n", "",
     "OtherTemplates.test_T16_collector_role_is_scoped_to_one_environment"),
    ("infra/github-oidc-role.yaml", "                  - transform-custom:ConverseStream\n", "                  - 'transform-custom:*'\n",
     "OtherTemplates.test_T18_ci_role_grants_only_what_the_cli_uses"),
    ("infra/github-oidc-role.yaml", ":package/AWS/spring-boot-version-upgrade'\n", ":package/*'\n",
     "OtherTemplates.test_T18_ci_role_grants_only_what_the_cli_uses"),
    ("infra/github-oidc-role.yaml", "                token.actions.githubusercontent.com:aud: sts.amazonaws.com\n", "",
     "OtherTemplates.test_T02_ci_role_trust_is_one_repository_and_one_ref"),
    ("infra/github-actions/workflows/cloud-modernization.yml", "      id-token: write   # mint the OIDC token for AssumeRoleWithWebIdentity\n      contents: read\n",
     "      id-token: write   # mint the OIDC token for AssumeRoleWithWebIdentity\n      contents: write\n",
     "Workflow.test_T20_the_agent_job_cannot_write_to_the_repository"),
    ("infra/github-actions/workflows/cloud-modernization.yml", "          persist-credentials: false\n\n      - name: Record the starting point",
     "          persist-credentials: true\n\n      - name: Record the starting point",
     "Workflow.test_T20_the_agent_job_cannot_write_to_the_repository"),
    ("infra/github-actions/workflows/cloud-modernization.yml", "uses: actions/setup-java@77dd5b2ce225ea11469928ac317850245a74ae78", "uses: actions/setup-java@v6",
     "Workflow.test_T24_every_action_is_pinned_to_a_full_commit"),
    ("infra/github-actions/workflows/cloud-modernization.yml", "          echo \"| Legs | ${LEGS} |\"", "          echo \"| Legs | ${{ inputs.legs }} |\"",
     "Workflow.test_T25_inputs_never_reach_a_shell_as_template_expressions"),
    ("infra/github-actions/workflows/cloud-modernization.yml", "              text = text.replace(v, f\"[REDACTED-{k}]\")", "              pass",
     "Workflow.test_T26_redaction_removes_credentials_that_need_escaping"),
    ("infra/guard.sh", 'ALLOWED_ACCOUNTS=""', 'ALLOWED_ACCOUNTS="${ALLOWED_ACCOUNTS:-}"',
     "Guard.test_T07_I2_an_exported_variable_cannot_approve_an_account"),
    ("infra/deploy.sh", 'bash "$HERE/guard.sh"', 'true',
     "Deploy.test_T07_nothing_is_deployed_when_the_guard_refuses"),
    ("infra/deploy.sh", "    TTLHours=\"$TTL_HOURS\" \\\n", "",
     "Deploy.test_I5_a_deploy_carries_the_ttl_and_project_tags"),
    ("infra/ttl-check.sh", "    print(\"OVERDUE\\tby \" + trunc(over) + \"\\t\" + suffix)", "    print(\"OK\\tby \" + trunc(over) + \"\\t\" + suffix)",
     "TtlCheck.test_I5_T10_finds_stacks_by_tag_and_reports_an_overdue_one"),
    ("infra/legacy-stack.yaml", "Prefix: log-bucket/, ExpirationInDays: 7,", "Prefix: log-bucket/,",
     "LegacyStack.test_T22_log_bucket_logs_itself_and_the_loop_expires"),
    ("infra/legacy-stack.yaml", "      DeletionProtection: true ", "      DeletionProtection: false ",
     "LegacyStack.test_T10_database_has_deletion_protection"),
    ("infra/teardown.sh", "  aws rds modify-db-cluster ", "  true ",
     "Teardown.test_T10_teardown_lifts_deletion_protection_on_its_own_cluster_before_deleting"),
    ("legacy-app/fetch.sh", 'if [ "$ACTUAL" != "$PINNED_COMMIT" ]; then', 'if false; then',
     "Published.test_T06_the_fetch_is_pinned_and_verified"),
    ("infra/legacy-stack.yaml", "            Condition:  # only on behalf of this account's databases (confused deputy)\n"
     "              StringEquals: {'aws:SourceAccount': !Ref 'AWS::AccountId'}\n",
     "            Condition:  # only on behalf of this account's databases (confused deputy)\n",
     "LegacyStack.test_T16_sandbox_service_roles_trust_only_this_account"),
    ("infra/legacy-stack.yaml", "{Id: ExpireReplacedVersions, Status: Enabled,", "{Id: ExpireReplacedVersions, Status: Disabled,",
     "LegacyStack.test_T22_context_bucket_versions_and_access_logs_expire"),
    ("infra/legacy-stack.yaml", "      Dimensions: [{Name: InstanceId, Value: !Ref AppInstance}]\n      Statistic: Maximum\n"
     "      Period: 60\n      EvaluationPeriods: 2\n      Threshold: 1\n      ComparisonOperator: GreaterThanOrEqualToThreshold\n"
     "      AlarmActions: [!Ref AlertTopic]\n",
     "      Dimensions: [{Name: InstanceId, Value: !Ref AppInstance}]\n      Statistic: Maximum\n"
     "      Period: 60\n      EvaluationPeriods: 2\n      Threshold: 1\n      ComparisonOperator: GreaterThanOrEqualToThreshold\n",
     "LegacyStack.test_T10_alarms_and_database_events_reach_the_alert_email"),
    ("infra/legacy-stack.yaml", "        - {Key: access_logs.s3.enabled, Value: 'true'}\n", "        - {Key: access_logs.s3.enabled, Value: 'false'}\n",
     "LegacyStack.test_T22_edge_load_balancer_logs_to_the_log_bucket"),
    ("docs/resources.md", "| `DbCpuAlarm` |", "| `DbCpuAlarmRenamed` |",
     "Published.test_published_every_resource_the_templates_create_is_listed"),
]

def run_test(test_file, name):
    """Run one test from the mutated copy, in this process; return True if it passed.

    The copy's test_controls.py is loaded under a unique module name, so its ROOT points at
    the mutated tree and nothing is shared with an earlier mutation's module.
    """
    module_name = f"mutated_test_controls_{abs(hash(str(test_file)))}"
    spec = importlib.util.spec_from_file_location(module_name, test_file)
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    try:
        spec.loader.exec_module(module)
        suite = unittest.defaultTestLoader.loadTestsFromName(name, module)
        result = unittest.TextTestRunner(stream=io.StringIO(), verbosity=0).run(suite)
        return result.wasSuccessful() and result.testsRun == 1
    finally:
        del sys.modules[module_name]

def main():
    survived = 0
    for path, old, new, test in MUTATIONS:
        with tempfile.TemporaryDirectory() as tmp:
            copy = pathlib.Path(tmp) / "tree"
            shutil.copytree(ROOT, copy, ignore=shutil.ignore_patterns(".git", "__pycache__", "upstream"))
            subprocess.run(["git", "init", "-q"], cwd=copy, check=True)
            subprocess.run(["git", "add", "-A"], cwd=copy, check=True)
            target = copy / path
            text = target.read_text()
            if text.count(old) != 1:
                print(f"  STALE     {test}: mutation target not found once in {path}")
                survived += 1
                continue
            target.write_text(text.replace(old, new))
            ok = not run_test(copy / "tests" / "test_controls.py", test)
            survived += 0 if ok else 1
            print(f"  {'KILLED  ' if ok else 'SURVIVED'}  {test}  <- {path}")
    print(f"\n{len(MUTATIONS) - survived}/{len(MUTATIONS)} mutations killed")
    return 1 if survived else 0

if __name__ == "__main__":
    sys.exit(main())
