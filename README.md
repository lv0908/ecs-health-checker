# ecs-health-checker

[![CI](https://github.com/lv0908/ecs-health-checker/actions/workflows/ci.yml/badge.svg)](https://github.com/lv0908/ecs-health-checker/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

A read-only command line tool that scans an AWS account for security and reliability
risks in **ECS Fargate** services: secrets in plaintext environment variables, security
groups open to the internet, containers with no logs, unpinned images, failing
deployments and more.

It is built to run on a laptop, in AWS CloudShell, or as a gate in a CI/CD pipeline.

- **Read-only by design.** Every AWS client is wrapped in a guard that only allows
  `Describe*`, `List*` and `Get*` calls, and a test fails the build if any other call
  appears in the code. The tool cannot change your account.
- **Never prints secrets.** Suspicious environment variables are reported by name with
  the value redacted.
- **22 checks** across task definitions, services, load balancers and clusters, each
  with a severity, a reason and a fix.
- **Table, JSON or Markdown output**, and `--fail-on` to break a pipeline on high findings.
- **Tested without AWS.** 63 tests; the end-to-end ones use [moto](https://github.com/getmoto/moto),
  an in-memory fake of AWS, on Python 3.9 to 3.13.
- **Terraform demo** that builds a small Fargate service with mistakes on purpose, so you
  can watch the checker find them.

## Example output

Real output from scanning the [Terraform demo](#try-it-terraform-demo) in a live AWS account, with the load balancer turned on (security group IDs replaced):

```text
$ ecs-health-checker --region eu-west-1 --cluster ehc-demo-cluster
Scanned 1 cluster(s), 1 service(s), 1 task definition(s) and 1 load balancer(s) in eu-west-1.

SEVERITY  CHECK        REGION     RESOURCE                               DETAIL
--------  -----------  ---------  -------------------------------------  ------
HIGH      ECS-SVC-001  eu-west-1  service/ehc-demo-cluster/ehc-demo-web  sg-0a1b2c3d4e5f60718 allows TCP port 80 from 0.0.0.0/0
HIGH      ECS-TD-001   eu-west-1  task_definition/ehc-demo-web:1         container 'web': API_TOKEN=<redacted, 21 chars> (name suggests a secret)
HIGH      ECS-TD-001   eu-west-1  task_definition/ehc-demo-web:1         container 'web': DB_PASSWORD=<redacted, 24 chars> (name suggests a secret)
MEDIUM    ECS-LB-002   eu-west-1  load_balancer/ehc-demo-alb             listener on port 80 serves plain HTTP
MEDIUM    ECS-SVC-002  eu-west-1  service/ehc-demo-cluster/ehc-demo-web  assignPublicIp is ENABLED
MEDIUM    ECS-TD-002   eu-west-1  task_definition/ehc-demo-web:1         container 'web' has no logConfiguration
MEDIUM    ECS-TD-007   eu-west-1  task_definition/ehc-demo-web:1         container 'web' uses 'public.ecr.aws/nginx/nginx:latest' (latest or no tag)
LOW       ECS-CL-001   eu-west-1  cluster/ehc-demo-cluster               containerInsights is not enabled
LOW       ECS-LB-001   eu-west-1  load_balancer/ehc-demo-alb             sg-0f9e8d7c6b5a43210 allows TCP port 80 from 0.0.0.0/0 (normal for a public site; confirm it is intended)
LOW       ECS-LB-004   eu-west-1  load_balancer/ehc-demo-alb             access_logs.s3.enabled is false
LOW       ECS-SVC-005  eu-west-1  service/ehc-demo-cluster/ehc-demo-web  deploymentCircuitBreaker is not enabled
LOW       ECS-SVC-006  eu-west-1  service/ehc-demo-cluster/ehc-demo-web  enableExecuteCommand is true
LOW       ECS-TD-004   eu-west-1  task_definition/ehc-demo-web:1         container 'web' has no user set, so it runs as the image default (often root)
LOW       ECS-TD-005   eu-west-1  task_definition/ehc-demo-web:1         container 'web' does not set readonlyRootFilesystem
LOW       ECS-TD-006   eu-west-1  task_definition/ehc-demo-web:1         container 'web' has no healthCheck
INFO      ECS-SVC-007  eu-west-1  service/ehc-demo-cluster/ehc-demo-web  desiredCount is 1

16 finding(s): 3 high, 4 medium, 8 low, 1 info.
```

## What it checks

| ID | Default severity | Check | Why it matters |
|---|---|---|---|
| ECS-TD-001 | HIGH | Secret stored as a plaintext environment variable | Plaintext variables are visible to anyone who can call `DescribeTaskDefinition`, show in the console and in Terraform state, and stay in every old revision. Values that look like AWS keys, private keys, GitHub/Slack/Stripe tokens or credentials in a URL are raised to CRITICAL. |
| ECS-TD-002 | MEDIUM | Container has no log configuration | Without a log driver the output is lost when the task stops, so incidents can't be investigated. |
| ECS-TD-003 | HIGH | Container runs in privileged mode | A privileged container has near-root access to its host. |
| ECS-TD-004 | MEDIUM | Container runs as root | Root inside the container makes a break-in far more damaging. LOW when `user` is simply not set, since the image may set its own. |
| ECS-TD-005 | LOW | Root filesystem is writable | A read-only root stops an attacker changing binaries or dropping tools. |
| ECS-TD-006 | LOW | Essential container has no health check | ECS only knows the process is running, not that it works. |
| ECS-TD-007 | MEDIUM | Image is not pinned | `latest` can change under you; only a digest is immutable. A version tag without a digest is INFO. |
| ECS-TD-008 | MEDIUM | Container adds Linux capabilities | Extra capabilities widen what a compromised container can do. HIGH for `SYS_ADMIN`, `NET_ADMIN`, `ALL` and similar. |
| ECS-TD-009 | HIGH | Task shares host namespaces | Host network, PID or IPC mode removes isolation from the host. |
| ECS-SVC-001 | HIGH | Service security group is open to the internet | Lets anyone reach the container directly, skipping the load balancer, TLS and any WAF. |
| ECS-SVC-002 | MEDIUM | Tasks get a public IP address | Puts every task on the internet. |
| ECS-SVC-003 | MEDIUM | Service is running fewer tasks than desired | Usually means crashing tasks or failing health checks. HIGH when no task is running. |
| ECS-SVC-004 | MEDIUM | Latest deployment failed | The service may be on an old or mixed version. |
| ECS-SVC-005 | LOW | Deployment circuit breaker is off | A bad deployment keeps retrying instead of rolling back. |
| ECS-SVC-006 | LOW | ECS Exec is enabled | An interactive shell into production should be a deliberate, logged choice. |
| ECS-SVC-007 | INFO | Service runs a single task | One task means downtime during every failure. |
| ECS-SVC-008 | MEDIUM | Fargate platform version is out of date | Versions before 1.4.0 miss security and storage features. |
| ECS-LB-001 | HIGH | Load balancer security group is open to the internet | Any port other than 80/443 open to `0.0.0.0/0` is almost always a mistake. 80/443 are reported as LOW for review. |
| ECS-LB-002 | MEDIUM | HTTP listener does not redirect to HTTPS | Cookies and logins travel unencrypted. |
| ECS-LB-003 | MEDIUM | Listener allows outdated TLS versions | TLS 1.0 and 1.1 are deprecated and fail most security baselines. |
| ECS-LB-004 | LOW | Load balancer access logs are off | Access logs are the record of who called the service. |
| ECS-CL-001 | LOW | Container Insights is off | Per-task CPU, memory and network metrics in CloudWatch. |

Run `ecs-health-checker --list-checks` to see the same list in the terminal.

## Install

```bash
pip install git+https://github.com/lv0908/ecs-health-checker.git
```

Or from a clone, for development:

```bash
git clone https://github.com/lv0908/ecs-health-checker.git
cd ecs-health-checker
pip install -e ".[dev]"
```

Or with Docker (the image runs as a non-root user):

```bash
docker build -t ecs-health-checker .
docker run --rm -v ~/.aws:/home/scanner/.aws:ro -e AWS_PROFILE ecs-health-checker --region eu-west-1
```

## Usage

The tool uses the normal AWS credential chain (environment variables, `~/.aws` profiles,
IAM Identity Center / `aws sso login`, or an instance or task role).

```bash
# Scan the default region of your profile
ecs-health-checker

# One region, one cluster
ecs-health-checker --region eu-west-1 --cluster web

# Every enabled region, as JSON
ecs-health-checker --all-regions --output json --output-file report.json

# CI gate: exit code 1 if anything is HIGH or CRITICAL
ecs-health-checker --region eu-west-1 --fail-on high

# Only show MEDIUM and above, and skip a check you have accepted
ecs-health-checker --min-severity medium --skip ECS-SVC-006
```

| Option | Meaning |
|---|---|
| `--profile NAME` | AWS CLI profile to use |
| `--region NAME` | Region to scan. Repeat for several. Default: the profile's region |
| `--all-regions` | Scan every region enabled in the account |
| `--cluster NAME` | Only scan this cluster (name or ARN). Repeat for several |
| `--output table\|json\|markdown` | Output format (default `table`). Markdown suits PR comments and pipeline summaries |
| `--output-file PATH` | Write the report to a file |
| `--min-severity LEVEL` | Hide findings below `info`, `low`, `medium`, `high` or `critical` |
| `--fail-on LEVEL` | Exit with code 1 if any finding is at or above this level |
| `--only ID` / `--skip ID` | Run only, or skip, some checks (repeat or comma-separate) |
| `--list-checks` | Print every check and exit |
| `--no-color` | Plain table output (colour is also off when `NO_COLOR` is set or output is piped) |

Exit codes: `0` finished (and nothing reached `--fail-on`), `1` findings at or above
`--fail-on`, `2` the scan could not run (no credentials, access denied, bad arguments).

## Permissions

The scanner only needs read access. The smallest policy is in
[`iam/ecs-health-checker-readonly.json`](iam/ecs-health-checker-readonly.json):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "ecs:ListClusters",
        "ecs:DescribeClusters",
        "ecs:ListServices",
        "ecs:DescribeServices",
        "ecs:DescribeTaskDefinition",
        "ec2:DescribeSecurityGroups",
        "ec2:DescribeRegions",
        "elasticloadbalancing:DescribeTargetGroups",
        "elasticloadbalancing:DescribeLoadBalancers",
        "elasticloadbalancing:DescribeListeners",
        "elasticloadbalancing:DescribeLoadBalancerAttributes"
      ],
      "Resource": "*"
    }
  ]
}
```

The AWS managed `ReadOnlyAccess` policy also covers it. Note that
`ecs:DescribeTaskDefinition` returns environment variable values, which is exactly why
plaintext secrets there are a risk. The scanner reads them to check them and never
prints or stores them.

If a permission is missing for an optional call (for example load balancer attributes),
the scan carries on and lists a warning at the end of the report.

## Use it in a pipeline

- GitHub Actions with OIDC (no stored keys): [`examples/github-actions.yml`](examples/github-actions.yml)
- Azure DevOps with the AWS Toolkit: [`examples/azure-pipelines.yml`](examples/azure-pipelines.yml)

Both run a daily scan, publish the report and fail on HIGH or CRITICAL findings.

## Try it: Terraform demo

[`demo/terraform`](demo/terraform) builds a small ECS Fargate service that is
**insecure on purpose**, so you can scan it and see real findings, then delete it.

What it creates: a VPC with two public subnets (no NAT gateway), one ECS cluster, one
Fargate service running one nginx task at the smallest size (0.25 vCPU, 0.5 GB), an IAM
task role and two security groups. With `-var create_alb=true` it also adds an
Application Load Balancer, which turns on the load balancer checks. Every resource is
tagged `Project = ecs-health-checker-demo`.

Mistakes built in: fake `DB_PASSWORD` and `API_TOKEN` in plaintext environment
variables, a security group open to `0.0.0.0/0`, a public IP on the task, no logging, the
`latest` image tag, no health check, root user, writable root filesystem, ECS Exec on, no
circuit breaker, Container Insights off, and (with the ALB) an HTTP listener with no HTTPS
redirect and no access logs.

**Cost.** Roughly 2 US cents an hour without the ALB (Fargate task plus one public IPv4
address), and roughly 5 to 6 cents an hour with it. Leaving it up for a full day is
around $0.50 without the ALB or around $1.30 with it. These are estimates from public
list prices for eu-west-1; check the AWS pricing pages for your region. **Run
`terraform destroy` as soon as you are done.**

### Run it from AWS CloudShell

CloudShell already has your credentials, Python and git. Only your home folder
(1 GB) is kept between sessions, and the Terraform AWS provider alone is about 800 MB, so
the steps below keep the provider in `/tmp` and only Terraform itself and the state file
in your home folder.

```bash
# 1. Install Terraform 1.17.3 into your home folder (once)
mkdir -p ~/bin && cd ~/bin
curl -sSLo tf.zip https://releases.hashicorp.com/terraform/1.17.3/terraform_1.17.3_linux_amd64.zip
unzip -o tf.zip terraform && rm tf.zip
grep -q 'HOME/bin' ~/.bashrc || echo 'export PATH=$HOME/bin:$PATH' >> ~/.bashrc
source ~/.bashrc && terraform version

# 2. Get the code and install the checker
# (CloudShell's python3 runs inside a virtualenv, so no --user here)
cd ~ && git clone https://github.com/lv0908/ecs-health-checker.git
cd ~/ecs-health-checker && python3 -m pip install .
ecs-health-checker --version

# 3. Deploy the demo (add -var create_alb=true to include the load balancer)
cd ~/ecs-health-checker/demo/terraform
export TF_DATA_DIR=/tmp/ehc-terraform
terraform init
terraform apply

# 4. Wait a minute or two for the task to start, then scan
ecs-health-checker --region eu-west-1 --cluster ehc-demo-cluster
ecs-health-checker --region eu-west-1 --cluster ehc-demo-cluster --output markdown --output-file ~/report.md

# 5. Delete everything
terraform destroy
```

If CloudShell restarts before you destroy, run the lines below first. The state file
is safe in your home folder; only the provider needs downloading again. If
`ecs-health-checker` is no longer found after a restart, the virtualenv was reset, so
install it again.

```bash
cd ~/ecs-health-checker && python3 -m pip install .    # only if the command is missing
cd ~/ecs-health-checker/demo/terraform
export TF_DATA_DIR=/tmp/ehc-terraform && terraform init
```

To double-check nothing is left behind, search **Resource Groups & Tag Editor** for the
tag `Project = ecs-health-checker-demo`.

## Development

```bash
pip install -e ".[dev]"
ruff check . && ruff format --check .
pytest --cov=ecs_health_checker
```

Project layout:

```text
src/ecs_health_checker/
  cli.py          argument parsing, exit codes
  collector.py    read-only AWS calls for one region
  readonly.py     the guard that blocks any non read-only AWS call
  engine.py       runs the checks over the collected inventory
  report.py       table, JSON and Markdown output
  checks/         one module per resource type; each check is a small decorated function
tests/            unit tests with plain dictionaries, and end-to-end tests with moto
demo/terraform/   the insecure-on-purpose demo
iam/              least-privilege IAM policy
examples/         GitHub Actions and Azure DevOps pipelines
```

### Adding a check

```python
@check(
    id="ECS-TD-010",
    title="Short title",
    severity=Severity.MEDIUM,
    scope="task_definition",  # or service, load_balancer, cluster
    rationale="Why it matters.",
    remediation="How to fix it.",
)
def my_check(task_definition):
    for container in task_definition.get("containerDefinitions", []):
        if something_is_wrong(container):
            yield Hit(f"container '{container['name']}' ...")
```

Add a unit test in `tests/test_checks.py`. If the check needs a new AWS call, it must be
a `Describe*`, `List*` or `Get*` call and the IAM policy above needs the matching action.

## Licence

MIT. See [LICENSE](LICENSE).
