"""Unit tests for each check, using plain dictionaries (no AWS needed)."""

from conftest import container, task_definition

from ecs_health_checker.checks import REGISTRY, all_checks
from ecs_health_checker.models import LoadBalancerContext, ServiceContext, Severity


def hits(check_id, obj):
    return list(REGISTRY[check_id].func(obj))


def service(**overrides):
    base = {
        "serviceName": "web",
        "launchType": "FARGATE",
        "platformVersion": "LATEST",
        "desiredCount": 2,
        "runningCount": 2,
        "deploymentController": {"type": "ECS"},
        "deploymentConfiguration": {"deploymentCircuitBreaker": {"enable": True, "rollback": True}},
        "networkConfiguration": {"awsvpcConfiguration": {"assignPublicIp": "DISABLED"}},
        "deployments": [{"id": "ecs-svc/1", "rolloutState": "COMPLETED"}],
    }
    base.update(overrides)
    return ServiceContext(
        region="eu-west-1", cluster_name="demo", service=base, task_definition=None
    )


def test_registry_ids_are_unique_and_documented():
    checks = all_checks()
    assert len(checks) == len({c.id for c in checks}) >= 20
    for chk in checks:
        assert chk.title and chk.rationale and chk.remediation


def test_clean_task_definition_has_no_findings():
    td = task_definition()
    for chk in all_checks():
        if chk.scope == "task_definition":
            assert hits(chk.id, td) == [], chk.id


def test_clean_service_has_no_findings():
    ctx = service()
    for chk in all_checks():
        if chk.scope == "service":
            assert hits(chk.id, ctx) == [], chk.id


# ---------------------------------------------------------------- task definition
def test_plaintext_secret_is_redacted():
    td = task_definition(container(environment=[{"name": "DB_PASSWORD", "value": "hunter2"}]))
    [hit] = hits("ECS-TD-001", td)
    assert "DB_PASSWORD" in hit.detail
    assert "hunter2" not in hit.detail
    assert hit.severity == Severity.HIGH


def test_missing_logs():
    td = task_definition(container(logConfiguration={}))
    assert len(hits("ECS-TD-002", td)) == 1


def test_privileged():
    assert len(hits("ECS-TD-003", task_definition(container(privileged=True)))) == 1


def test_root_user_explicit_and_default():
    [explicit] = hits("ECS-TD-004", task_definition(container(user="0:0")))
    assert explicit.severity is None  # uses the check default (MEDIUM)
    [default] = hits("ECS-TD-004", task_definition(container(user="")))
    assert default.severity == Severity.LOW


def test_writable_root_fs():
    td = task_definition(container(readonlyRootFilesystem=False))
    assert len(hits("ECS-TD-005", td)) == 1


def test_health_check_only_for_essential_containers():
    td = task_definition(
        container(name="app", healthCheck=None),
        container(name="sidecar", essential=False, healthCheck=None),
    )
    [hit] = hits("ECS-TD-006", td)
    assert "'app'" in hit.detail


def test_unpinned_image():
    [latest] = hits("ECS-TD-007", task_definition(container(image="nginx:latest")))
    assert latest.severity is None
    [tagged] = hits("ECS-TD-007", task_definition(container(image="nginx:1.27")))
    assert tagged.severity == Severity.INFO


def test_capabilities():
    td = task_definition(container(linuxParameters={"capabilities": {"add": ["SYS_ADMIN"]}}))
    [hit] = hits("ECS-TD-008", td)
    assert hit.severity == Severity.HIGH


def test_host_namespaces():
    td = task_definition(networkMode="host", pidMode="host")
    [hit] = hits("ECS-TD-009", td)
    assert "networkMode=host" in hit.detail and "pidMode=host" in hit.detail


# ------------------------------------------------------------------------ service
def test_service_sg_open():
    ctx = service()
    ctx.security_groups = [
        {
            "GroupId": "sg-app",
            "IpPermissions": [
                {
                    "IpProtocol": "tcp",
                    "FromPort": 80,
                    "ToPort": 80,
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                }
            ],
        }
    ]
    [hit] = hits("ECS-SVC-001", ctx)
    assert "sg-app" in hit.detail and "port 80" in hit.detail


def test_public_ip():
    ctx = service(networkConfiguration={"awsvpcConfiguration": {"assignPublicIp": "ENABLED"}})
    assert len(hits("ECS-SVC-002", ctx)) == 1


def test_under_capacity():
    [partial] = hits("ECS-SVC-003", service(desiredCount=3, runningCount=1))
    assert partial.severity is None and "1 of 3" in partial.detail
    [none] = hits("ECS-SVC-003", service(desiredCount=2, runningCount=0))
    assert none.severity == Severity.HIGH
    assert hits("ECS-SVC-003", service(desiredCount=0, runningCount=0)) == []


def test_failed_deployment():
    ctx = service(
        deployments=[{"id": "d1", "rolloutState": "FAILED", "rolloutStateReason": "boom"}]
    )
    [hit] = hits("ECS-SVC-004", ctx)
    assert "boom" in hit.detail


def test_circuit_breaker():
    assert len(hits("ECS-SVC-005", service(deploymentConfiguration={}))) == 1
    blue_green = service(deploymentController={"type": "CODE_DEPLOY"}, deploymentConfiguration={})
    assert hits("ECS-SVC-005", blue_green) == []


def test_exec_and_single_task_and_platform():
    assert len(hits("ECS-SVC-006", service(enableExecuteCommand=True))) == 1
    assert len(hits("ECS-SVC-007", service(desiredCount=1, runningCount=1))) == 1
    assert len(hits("ECS-SVC-008", service(platformVersion="1.3.0"))) == 1
    assert hits("ECS-SVC-008", service(platformVersion="1.4.0")) == []


# ------------------------------------------------------------------ load balancer
def lb(**overrides):
    base = dict(
        arn="arn:aws:elasticloadbalancing:eu-west-1:1:loadbalancer/app/web/1",
        name="web",
        type="application",
        scheme="internet-facing",
        region="eu-west-1",
    )
    base.update(overrides)
    return LoadBalancerContext(**base)


def test_lb_sg_web_ports_low_other_ports_high():
    ctx = lb(
        security_groups=[
            {
                "GroupId": "sg-lb",
                "IpPermissions": [
                    {
                        "IpProtocol": "tcp",
                        "FromPort": 443,
                        "ToPort": 443,
                        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                    },
                    {
                        "IpProtocol": "tcp",
                        "FromPort": 8080,
                        "ToPort": 8080,
                        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                    },
                ],
            }
        ]
    )
    web, other = hits("ECS-LB-001", ctx)
    assert web.severity == Severity.LOW
    assert other.severity is None and "8080" in other.detail


def test_http_listener_redirect():
    plain = lb(
        listeners=[{"Port": 80, "Protocol": "HTTP", "DefaultActions": [{"Type": "forward"}]}]
    )
    assert len(hits("ECS-LB-002", plain)) == 1
    redirect = lb(
        listeners=[
            {
                "Port": 80,
                "Protocol": "HTTP",
                "DefaultActions": [{"Type": "redirect", "RedirectConfig": {"Protocol": "HTTPS"}}],
            }
        ]
    )
    assert hits("ECS-LB-002", redirect) == []


def test_outdated_tls_and_access_logs():
    ctx = lb(
        listeners=[{"Port": 443, "Protocol": "HTTPS", "SslPolicy": "ELBSecurityPolicy-2016-08"}],
        attributes={"access_logs.s3.enabled": "false"},
    )
    assert len(hits("ECS-LB-003", ctx)) == 1
    assert len(hits("ECS-LB-004", ctx)) == 1


# ------------------------------------------------------------------------ cluster
def test_container_insights():
    assert len(hits("ECS-CL-001", {"settings": []})) == 1
    on = {"settings": [{"name": "containerInsights", "value": "enhanced"}]}
    assert hits("ECS-CL-001", on) == []
