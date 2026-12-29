"""End-to-end tests against moto's in-memory AWS. No real account is used."""

import json

import boto3
import pytest
from conftest import REGION
from moto import mock_aws

from ecs_health_checker.cli import EXIT_ERROR, EXIT_FINDINGS, EXIT_OK, main
from ecs_health_checker.collector import RegionCollector
from ecs_health_checker.engine import run_checks


@pytest.fixture
def aws():
    with mock_aws():
        yield boto3.Session(region_name=REGION)


def build_demo(session, *, with_alb=True):
    """A small, deliberately misconfigured Fargate setup."""
    ec2 = session.client("ec2")
    ecs = session.client("ecs")
    elbv2 = session.client("elbv2")

    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    subnets = [
        ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=az)["Subnet"]["SubnetId"]
        for cidr, az in (("10.0.1.0/24", f"{REGION}a"), ("10.0.2.0/24", f"{REGION}b"))
    ]
    app_sg = ec2.create_security_group(GroupName="app", Description="app", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=app_sg,
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }
        ],
    )

    ecs.create_cluster(clusterName="demo")
    ecs.register_task_definition(
        family="demo-web",
        networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"],
        cpu="256",
        memory="512",
        containerDefinitions=[
            {
                "name": "web",
                "image": "public.ecr.aws/nginx/nginx:latest",
                "essential": True,
                "environment": [
                    {"name": "DB_PASSWORD", "value": "not-a-real-password"},
                    {"name": "LOG_LEVEL", "value": "info"},
                ],
            }
        ],
    )

    load_balancers = []
    if with_alb:
        lb_sg = ec2.create_security_group(GroupName="lb", Description="lb", VpcId=vpc)["GroupId"]
        ec2.authorize_security_group_ingress(
            GroupId=lb_sg,
            IpPermissions=[
                {
                    "IpProtocol": "tcp",
                    "FromPort": 80,
                    "ToPort": 80,
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                }
            ],
        )
        lb_arn = elbv2.create_load_balancer(
            Name="demo-alb", Subnets=subnets, SecurityGroups=[lb_sg], Scheme="internet-facing"
        )["LoadBalancers"][0]["LoadBalancerArn"]
        tg_arn = elbv2.create_target_group(
            Name="demo-tg", Protocol="HTTP", Port=80, VpcId=vpc, TargetType="ip"
        )["TargetGroups"][0]["TargetGroupArn"]
        elbv2.create_listener(
            LoadBalancerArn=lb_arn,
            Protocol="HTTP",
            Port=80,
            DefaultActions=[{"Type": "forward", "TargetGroupArn": tg_arn}],
        )
        load_balancers = [{"targetGroupArn": tg_arn, "containerName": "web", "containerPort": 80}]

    ecs.create_service(
        cluster="demo",
        serviceName="web",
        taskDefinition="demo-web",
        desiredCount=1,
        launchType="FARGATE",
        loadBalancers=load_balancers,
        networkConfiguration={
            "awsvpcConfiguration": {
                "subnets": subnets,
                "securityGroups": [app_sg],
                "assignPublicIp": "ENABLED",
            }
        },
    )
    return session


def test_collector_and_checks_find_the_planted_problems(aws):
    build_demo(aws)
    inventory = RegionCollector(aws, REGION).collect()

    assert len(inventory.clusters) == 1
    assert len(inventory.services) == 1
    assert len(inventory.task_definitions) == 1
    assert len(inventory.load_balancers) == 1

    findings = run_checks(inventory)
    ids = {f.check_id for f in findings}
    for expected in (
        "ECS-TD-001",  # plaintext secret
        "ECS-TD-002",  # no logs
        "ECS-TD-007",  # :latest
        "ECS-SVC-001",  # app SG open on 22
        "ECS-SVC-002",  # public IP
        "ECS-LB-001",  # LB open on 80
        "ECS-LB-002",  # HTTP without redirect
        "ECS-CL-001",  # container insights off
    ):
        assert expected in ids, expected

    secret = next(f for f in findings if f.check_id == "ECS-TD-001")
    assert "not-a-real-password" not in secret.detail
    assert not any("LOG_LEVEL" in f.detail for f in findings if f.check_id == "ECS-TD-001")


def test_cluster_filter(aws):
    build_demo(aws, with_alb=False)
    aws.client("ecs").create_cluster(clusterName="other")
    inventory = RegionCollector(aws, REGION, cluster_filter=["other"]).collect()
    assert [c["clusterName"] for c in inventory.clusters] == ["other"]
    assert inventory.services == []


def test_cli_json_output_and_fail_on(aws, capsys):
    build_demo(aws, with_alb=False)
    code = main(["--region", REGION, "--output", "json", "--fail-on", "high"], session=aws)
    assert code == EXIT_FINDINGS
    report = json.loads(capsys.readouterr().out)
    assert report["scanned"]["services"] == 1
    assert report["summary"]["HIGH"] >= 1
    assert "not-a-real-password" not in json.dumps(report)


def test_cli_passes_when_threshold_not_reached(aws, capsys):
    build_demo(aws, with_alb=False)
    code = main(["--region", REGION, "--only", "ECS-CL-001", "--fail-on", "medium"], session=aws)
    assert code == EXIT_OK
    assert "ECS-CL-001" in capsys.readouterr().out


def test_cli_table_and_markdown(aws, capsys, tmp_path):
    build_demo(aws, with_alb=False)
    assert main(["--region", REGION, "--no-color"], session=aws) == EXIT_OK
    out = capsys.readouterr().out
    assert "SEVERITY" in out and "ECS-TD-001" in out

    target = tmp_path / "report.md"
    main(["--region", REGION, "--output", "markdown", "--output-file", str(target)], session=aws)
    text = target.read_text()
    assert text.startswith("## ECS health check") and "| HIGH |" in text


def test_empty_account(aws, capsys):
    assert main(["--region", REGION, "--fail-on", "info"], session=aws) == EXIT_OK
    assert "No findings." in capsys.readouterr().out


def test_unknown_check_id_is_an_error(aws):
    with pytest.raises(SystemExit) as exc:
        main(["--region", REGION, "--only", "NOPE-1"], session=aws)
    assert exc.value.code == 2


def test_list_checks(capsys):
    assert main(["--list-checks"]) == EXIT_OK
    assert "ECS-TD-001" in capsys.readouterr().out


def test_access_denied_is_reported(monkeypatch, aws, capsys):
    from botocore.exceptions import ClientError

    def deny(*args, **kwargs):
        raise ClientError(
            {"Error": {"Code": "AccessDeniedException", "Message": "no"}}, "ListClusters"
        )

    monkeypatch.setattr(RegionCollector, "_list_clusters", deny)
    assert main(["--region", REGION], session=aws) == EXIT_ERROR
    assert "AccessDeniedException" in capsys.readouterr().err


def test_no_credentials_message(monkeypatch, aws, capsys):
    from botocore.exceptions import NoCredentialsError

    def no_creds(*args, **kwargs):
        raise NoCredentialsError()

    monkeypatch.setattr(RegionCollector, "_list_clusters", no_creds)
    assert main(["--region", REGION], session=aws) == EXIT_ERROR
    assert "no AWS credentials found" in capsys.readouterr().err
