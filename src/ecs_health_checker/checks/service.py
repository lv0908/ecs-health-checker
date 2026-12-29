"""Checks on ECS services: exposure, health and deployment safety."""

from __future__ import annotations

from collections.abc import Iterator

from ..models import ServiceContext, Severity
from .helpers import world_open_rules
from .registry import Hit, check


@check(
    id="ECS-SVC-001",
    title="Service security group is open to the internet",
    severity=Severity.HIGH,
    scope="service",
    rationale=(
        "Tasks should only accept traffic from their load balancer or other known "
        "sources. A 0.0.0.0/0 rule lets anyone reach the container directly, "
        "skipping the load balancer, TLS and any WAF in front of it."
    ),
    remediation=(
        "Replace the 0.0.0.0/0 rule with a rule that allows only the load balancer's "
        "security group (or a known CIDR range)."
    ),
)
def service_sg_open(ctx: ServiceContext) -> Iterator[Hit]:
    for rule in world_open_rules(ctx.security_groups):
        yield Hit(rule.describe())


@check(
    id="ECS-SVC-002",
    title="Tasks get a public IP address",
    severity=Severity.MEDIUM,
    scope="service",
    rationale=(
        "A public IP puts every task on the internet. Combined with a loose "
        "security group, the container is directly reachable."
    ),
    remediation=(
        "Run tasks in private subnets with `assignPublicIp: DISABLED` and reach the "
        "internet through a NAT gateway or VPC endpoints."
    ),
)
def public_ip(ctx: ServiceContext) -> Iterator[Hit]:
    network = ctx.service.get("networkConfiguration", {}).get("awsvpcConfiguration", {})
    if network.get("assignPublicIp") == "ENABLED":
        yield Hit("assignPublicIp is ENABLED")


@check(
    id="ECS-SVC-003",
    title="Service is running fewer tasks than desired",
    severity=Severity.MEDIUM,
    scope="service",
    rationale=(
        "Fewer running tasks than desired usually means tasks are crashing, failing "
        "health checks or cannot be placed."
    ),
    remediation=(
        "Check the service events and stopped task reasons (`aws ecs describe-tasks`) "
        "and the container logs."
    ),
)
def under_capacity(ctx: ServiceContext) -> Iterator[Hit]:
    desired = int(ctx.service.get("desiredCount", 0))
    running = int(ctx.service.get("runningCount", 0))
    if desired > 0 and running < desired:
        severity = Severity.HIGH if running == 0 else None
        yield Hit(f"{running} of {desired} tasks running", severity)


@check(
    id="ECS-SVC-004",
    title="Latest deployment failed",
    severity=Severity.MEDIUM,
    scope="service",
    rationale="A failed rollout can leave the service on an old or mixed version.",
    remediation="Read the service events, fix the cause and redeploy.",
)
def failed_deployment(ctx: ServiceContext) -> Iterator[Hit]:
    for deployment in ctx.service.get("deployments", []):
        if deployment.get("rolloutState") == "FAILED":
            reason = deployment.get("rolloutStateReason", "no reason given")
            yield Hit(f"deployment {deployment.get('id', '?')} FAILED: {reason}")


@check(
    id="ECS-SVC-005",
    title="Deployment circuit breaker is off",
    severity=Severity.LOW,
    scope="service",
    rationale=(
        "Without the circuit breaker a bad deployment keeps retrying forever instead "
        "of stopping and rolling back."
    ),
    remediation="Enable `deploymentCircuitBreaker` with `rollback: true`.",
)
def circuit_breaker(ctx: ServiceContext) -> Iterator[Hit]:
    controller = ctx.service.get("deploymentController", {}).get("type", "ECS")
    if controller != "ECS":
        return
    breaker = ctx.service.get("deploymentConfiguration", {}).get("deploymentCircuitBreaker", {})
    if not breaker.get("enable"):
        yield Hit("deploymentCircuitBreaker is not enabled")
    elif not breaker.get("rollback"):
        yield Hit("deploymentCircuitBreaker is enabled but rollback is off", Severity.INFO)


@check(
    id="ECS-SVC-006",
    title="ECS Exec is enabled",
    severity=Severity.LOW,
    scope="service",
    rationale=(
        "ECS Exec gives an interactive shell inside running tasks. It is useful for "
        "debugging but should be a deliberate, logged choice in production."
    ),
    remediation=(
        "Turn off `enableExecuteCommand` when not needed, or restrict "
        "`ecs:ExecuteCommand` in IAM and turn on session logging."
    ),
)
def exec_enabled(ctx: ServiceContext) -> Iterator[Hit]:
    if ctx.service.get("enableExecuteCommand"):
        yield Hit("enableExecuteCommand is true")


@check(
    id="ECS-SVC-007",
    title="Service runs a single task",
    severity=Severity.INFO,
    scope="service",
    rationale="One task means one Availability Zone and downtime during every failure.",
    remediation="Run at least two tasks spread across Availability Zones for production.",
)
def single_task(ctx: ServiceContext) -> Iterator[Hit]:
    if int(ctx.service.get("desiredCount", 0)) == 1:
        yield Hit("desiredCount is 1")


@check(
    id="ECS-SVC-008",
    title="Fargate platform version is out of date",
    severity=Severity.MEDIUM,
    scope="service",
    rationale=(
        "Linux platform versions before 1.4.0 miss security and storage features "
        "(for example encrypted ephemeral storage)."
    ),
    remediation="Set `platformVersion` to `LATEST` or at least `1.4.0`.",
)
def old_platform(ctx: ServiceContext) -> Iterator[Hit]:
    version = ctx.service.get("platformVersion")
    if ctx.service.get("launchType") != "FARGATE" or not version or version == "LATEST":
        return
    try:
        parts = tuple(int(p) for p in version.split("."))
    except ValueError:
        return
    if parts < (1, 4, 0):
        yield Hit(f"platformVersion is {version}")
