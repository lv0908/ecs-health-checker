"""Checks on the load balancers in front of ECS services."""

from __future__ import annotations

from collections.abc import Iterator

from ..models import LoadBalancerContext, Severity
from .helpers import world_open_rules
from .registry import Hit, check

# Listener policies that still allow TLS 1.0 or 1.1.
OUTDATED_TLS_POLICIES = {
    "ELBSecurityPolicy-2015-05",
    "ELBSecurityPolicy-2016-08",
    "ELBSecurityPolicy-TLS-1-0-2015-04",
    "ELBSecurityPolicy-TLS-1-1-2017-01",
    "ELBSecurityPolicy-FS-2018-06",
    "ELBSecurityPolicy-FS-1-1-2019-08",
    "ELBSecurityPolicy-TLS13-1-0-2021-06",
    "ELBSecurityPolicy-TLS13-1-1-2021-06",
}


@check(
    id="ECS-LB-001",
    title="Load balancer security group is open to the internet",
    severity=Severity.HIGH,
    scope="load_balancer",
    rationale=(
        "Internet-facing load balancers usually need 80 and 443 open, but any other "
        "port open to 0.0.0.0/0 is almost always a mistake."
    ),
    remediation=(
        "Allow only ports 80/443 from the internet. If traffic should only come from "
        "a CDN or WAF, allow just those ranges."
    ),
)
def lb_sg_open(lb: LoadBalancerContext) -> Iterator[Hit]:
    for rule in world_open_rules(lb.security_groups):
        if rule.web_only:
            yield Hit(
                f"{rule.describe()} (normal for a public site; confirm it is intended)",
                Severity.LOW,
            )
        else:
            yield Hit(rule.describe())


@check(
    id="ECS-LB-002",
    title="HTTP listener does not redirect to HTTPS",
    severity=Severity.MEDIUM,
    scope="load_balancer",
    rationale="Traffic on a plain HTTP listener, including cookies and logins, is unencrypted.",
    remediation="Change the port 80 listener's default action to a redirect to HTTPS (301).",
)
def http_without_redirect(lb: LoadBalancerContext) -> Iterator[Hit]:
    if lb.type != "application":
        return
    for listener in lb.listeners:
        if listener.get("Protocol") != "HTTP":
            continue
        actions = listener.get("DefaultActions", [])
        redirects = any(
            a.get("Type") == "redirect"
            and a.get("RedirectConfig", {}).get("Protocol", "").upper() == "HTTPS"
            for a in actions
        )
        if not redirects:
            yield Hit(f"listener on port {listener.get('Port')} serves plain HTTP")


@check(
    id="ECS-LB-003",
    title="Listener allows outdated TLS versions",
    severity=Severity.MEDIUM,
    scope="load_balancer",
    rationale=(
        "TLS 1.0 and 1.1 are deprecated and fail most security baselines (for example PCI DSS)."
    ),
    remediation="Use a TLS 1.2+ policy such as `ELBSecurityPolicy-TLS13-1-2-2021-06`.",
)
def outdated_tls(lb: LoadBalancerContext) -> Iterator[Hit]:
    for listener in lb.listeners:
        policy = listener.get("SslPolicy")
        if listener.get("Protocol") in {"HTTPS", "TLS"} and policy in OUTDATED_TLS_POLICIES:
            yield Hit(f"listener on port {listener.get('Port')} uses {policy}")


@check(
    id="ECS-LB-004",
    title="Load balancer access logs are off",
    severity=Severity.LOW,
    scope="load_balancer",
    rationale="Access logs are the record of who called the service, needed for incident response.",
    remediation="Set `access_logs.s3.enabled` to true and choose an S3 bucket.",
)
def access_logs(lb: LoadBalancerContext) -> Iterator[Hit]:
    if lb.type != "application" or not lb.attributes:
        return
    if lb.attributes.get("access_logs.s3.enabled", "false").lower() != "true":
        yield Hit("access_logs.s3.enabled is false")
