# Resources this solution creates

Every resource each template creates, and what the study creates outside CloudFormation.
`tests/test_controls.py` fails if a template gains a resource that is not listed here.

## `infra/legacy-stack.yaml`

Deployed by `infra/deploy.sh`.

| Logical ID | Type | Created when | Purpose |
|---|---|---|---|
| `Vpc` | `AWS::EC2::VPC` | always | Isolated VPC for the sandbox |
| `FlowLogGroup` | `AWS::Logs::LogGroup` | always | VPC flow logs, 7-day retention, encrypted with LogKey |
| `FlowLogRole` | `AWS::IAM::Role` | always | Lets VPC Flow Logs write to FlowLogGroup; trusted only for this account's flow logs |
| `FlowLog` | `AWS::EC2::FlowLog` | always | Flow log for all VPC traffic |
| `InternetGateway` | `AWS::EC2::InternetGateway` | always | Egress path for the NAT gateway (and the ALB in edge mode) |
| `IgwAttachment` | `AWS::EC2::VPCGatewayAttachment` | always | Attaches the internet gateway |
| `PublicSubnetA` | `AWS::EC2::Subnet` | always | NAT gateway; ALB in edge mode |
| `PublicSubnetB` | `AWS::EC2::Subnet` | always | Second AZ for the ALB in edge mode |
| `AppSubnet` | `AWS::EC2::Subnet` | always | Private subnet for the application instance |
| `DbSubnetA` | `AWS::EC2::Subnet` | always | Database subnet |
| `DbSubnetB` | `AWS::EC2::Subnet` | always | Database subnet, second AZ |
| `PublicRouteTable` | `AWS::EC2::RouteTable` | always | Routes for the public subnets |
| `PublicRoute` | `AWS::EC2::Route` | always | Default route to the internet gateway |
| `PublicSubnetARta` | `AWS::EC2::SubnetRouteTableAssociation` | always | Route table association |
| `PublicSubnetBRta` | `AWS::EC2::SubnetRouteTableAssociation` | always | Route table association |
| `NatEip` | `AWS::EC2::EIP` | always | Elastic IP for the NAT gateway |
| `NatGateway` | `AWS::EC2::NatGateway` | always | HTTPS egress for the private instance |
| `PrivateRouteTable` | `AWS::EC2::RouteTable` | always | Routes for the application subnet |
| `PrivateRoute` | `AWS::EC2::Route` | always | Default route to the NAT gateway |
| `AppSubnetRta` | `AWS::EC2::SubnetRouteTableAssociation` | always | Route table association |
| `LogKey` | `AWS::KMS::Key` | always | Customer managed key for the log groups, rotation on |
| `LogBucket` | `AWS::S3::Bucket` | always | S3 server access logs and, in edge mode, load balancer access logs; logs itself; logs expire after 7 or 30 days |
| `ContextBucket` | `AWS::S3::Bucket` | always | Business context for AWS Continuum; replaced versions expire after 30 days |
| `LogBucketPolicy` | `AWS::S3::BucketPolicy` | always | Grants S3 log delivery (scoped by source ARN and account) and load balancer log delivery (this account's path only); refuses plain HTTP |
| `ContextBucketPolicy` | `AWS::S3::BucketPolicy` | always | Refuses plain HTTP |
| `DbSubnetGroup` | `AWS::RDS::DBSubnetGroup` | always | The two database subnets |
| `DbSecurityGroup` | `AWS::EC2::SecurityGroup` | always | MySQL from the application security group only |
| `AuroraCluster` | `AWS::RDS::DBCluster` | always | Aurora MySQL, encrypted, RDS-managed credential, deletion protection on |
| `AuroraInstance` | `AWS::RDS::DBInstance` | always | The cluster's one instance, not publicly accessible, Enhanced Monitoring on |
| `RdsMonitoringRole` | `AWS::IAM::Role` | always | Lets Enhanced Monitoring publish; trusted only for this account's databases |
| `AppSecurityGroup` | `AWS::EC2::SecurityGroup` | always | No ingress in private mode; HTTPS egress and MySQL to the database only |
| `AppEgressToDb` | `AWS::EC2::SecurityGroupEgress` | always | MySQL egress to the database security group |
| `AppIngressFromAlb` | `AWS::EC2::SecurityGroupIngress` | `NetworkExposure=edge-allowlist` | Port 8080 from the ALB only |
| `AppLogGroup` | `AWS::Logs::LogGroup` | always | Application logs, encrypted with LogKey |
| `AppRole` | `AWS::IAM::Role` | always | Session Manager, its own log group, its own database secret |
| `AppInstanceProfile` | `AWS::IAM::InstanceProfile` | always | Instance profile for AppRole |
| `AppInstance` | `AWS::EC2::Instance` | always | Private instance running the application; IMDSv2 required, encrypted volume |
| `AlbSecurityGroup` | `AWS::EC2::SecurityGroup` | `NetworkExposure=edge-allowlist` | Port 80 from PresenterCidr only |
| `Alb` | `AWS::ElasticLoadBalancingV2::LoadBalancer` | `NetworkExposure=edge-allowlist` | Internet-facing load balancer; access logs to LogBucket |
| `AlbTargetGroup` | `AWS::ElasticLoadBalancingV2::TargetGroup` | `NetworkExposure=edge-allowlist` | The application instance on port 8080 |
| `AlbListener` | `AWS::ElasticLoadBalancingV2::Listener` | `NetworkExposure=edge-allowlist` | HTTP listener (T-31) |
| `PresenterIpSet` | `AWS::WAFv2::IPSet` | `NetworkExposure=edge-allowlist` | The one presenter address |
| `WebAcl` | `AWS::WAFv2::WebACL` | `NetworkExposure=edge-allowlist` | Default-block web ACL allowing the presenter only |
| `WebAclAssociation` | `AWS::WAFv2::WebACLAssociation` | `NetworkExposure=edge-allowlist` | Attaches the web ACL to the ALB |
| `Budget` | `AWS::Budgets::Budget` | always | Monthly cost budget; emails AlertEmail at 50% and 80% actual, 100% forecast |
| `AlertKey` | `AWS::KMS::Key` | always | Customer managed key for the alert topic, rotation on |
| `AlertTopic` | `AWS::SNS::Topic` | always | Encrypted topic; emails AlertEmail (confirm the subscription) |
| `AlertTopicPolicy` | `AWS::SNS::TopicPolicy` | always | Only this account's alarms and databases may publish |
| `DbEventSubscription` | `AWS::RDS::EventSubscription` | always | Every event for the Aurora cluster, to AlertTopic |
| `AppStatusCheckAlarm` | `AWS::CloudWatch::Alarm` | always | Instance status check failed for two minutes, to AlertTopic |
| `DbCpuAlarm` | `AWS::CloudWatch::Alarm` | always | Database CPU above 80% for 15 minutes, to AlertTopic |

## `infra/agent-space.yaml`

Deployed by `scripts/wire-agent-space.sh`.

| Logical ID | Type | Created when | Purpose |
|---|---|---|---|
| `AgentSpace` | `AWS::SecurityAgent::AgentSpace` | always | AWS Security Agent agent space, wired to the sandbox stack's resources |

## `infra/collector-access.yaml`

Deployed by the AWS CLI, only if you create a collector.

| Logical ID | Type | Created when | Purpose |
|---|---|---|---|
| `CollectorDataAccessRole` | `AWS::IAM::Role` | always | Role AWS Continuum assumes for one environment against a collector |

## `infra/github-oidc-role.yaml`

Deployed by the AWS CLI, for act two.

| Logical ID | Type | Created when | Purpose |
|---|---|---|---|
| `GitHubOidcProvider` | `AWS::IAM::OIDCProvider` | no GitHub OIDC provider exists | GitHub's OIDC provider, created only if the account has none |
| `TransformCustomCiRole` | `AWS::IAM::Role` | always | Act two's CI role: one repository and ref, three AWS Transform custom actions |

## Created by AWS services on the stack's behalf

| Resource | Created by | Removed by |
|---|---|---|
| Secrets Manager secret holding the database credential | Aurora (`ManageMasterUserPassword`) | Deleting the stack |
| Log groups `/aws/rds/cluster/<cluster>/audit` and `/error` | Aurora log exports | Not removed; delete them by hand |
| Log group `RDSOSMetrics` (account-wide) | Enhanced Monitoring | Not removed; shared with other databases in the account |
| SNS subscription confirmation email to `AlertEmail` | `AlertTopic` | Deleting the stack |

## Created outside CloudFormation

| Resource | Created by | Removed by |
|---|---|---|
| AWS Continuum integration (source-code connection) | You, in the console or AWS CLI | `infra/teardown.sh` prints the command |
| AWS Continuum environment | You, in the console or AWS CLI | `infra/teardown.sh` prints the command; it bills until deleted |
| AWS Continuum collector (optional) | You, in the AWS CLI | `infra/teardown.sh` prints the command |
| AWS Config configuration recorder | The Continuum collector, if you create one | Not removed; account-level |
| AWS Transform custom transformation jobs | The act-two workflow | Not removed; billed per agent-minute while they run |
