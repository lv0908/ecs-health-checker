"""Runs the registered checks over an inventory and returns findings."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from .checks import Check, all_checks
from .models import Finding, Inventory, Severity


def _region_from_arn(arn: str) -> str:
    parts = arn.split(":")
    return parts[3] if len(parts) > 3 else ""


def select_checks(only: Iterable[str] = (), skip: Iterable[str] = ()) -> list[Check]:
    only_set = {c.upper() for c in only}
    skip_set = {c.upper() for c in skip}
    known = {c.id for c in all_checks()}
    unknown = (only_set | skip_set) - known
    if unknown:
        raise ValueError(f"unknown check id(s): {', '.join(sorted(unknown))}")
    return [c for c in all_checks() if (not only_set or c.id in only_set) and c.id not in skip_set]


def _targets(scope: str, inventory: Inventory) -> list[tuple[Any, str, str, str]]:
    """Return (object, region, resource type, resource label) for a scope."""
    if scope == "task_definition":
        return [
            (
                td,
                _region_from_arn(arn),
                "task_definition",
                f"{td.get('family', '?')}:{td.get('revision', '?')}",
            )
            for arn, td in inventory.task_definitions.items()
        ]
    if scope == "service":
        return [(s, s.region, "service", s.name) for s in inventory.services]
    if scope == "load_balancer":
        return [
            (lb, lb.region, "load_balancer", lb.name) for lb in inventory.load_balancers.values()
        ]
    if scope == "cluster":
        return [
            (c, c.get("_region", ""), "cluster", c.get("clusterName", "?"))
            for c in inventory.clusters
        ]
    raise ValueError(scope)


def run_checks(
    inventory: Inventory,
    checks: list[Check] | None = None,
    min_severity: Severity = Severity.INFO,
) -> list[Finding]:
    findings: list[Finding] = []
    for chk in checks if checks is not None else all_checks():
        for obj, region, resource_type, label in _targets(chk.scope, inventory):
            for hit in chk.func(obj):
                severity = hit.severity if hit.severity is not None else chk.severity
                if severity < min_severity:
                    continue
                findings.append(
                    Finding(
                        check_id=chk.id,
                        title=chk.title,
                        severity=severity,
                        region=region,
                        resource_type=resource_type,
                        resource=label,
                        detail=hit.detail,
                        remediation=chk.remediation,
                    )
                )
    findings.sort(key=lambda f: (-f.severity, f.check_id, f.region, f.resource, f.detail))
    return findings


def summarize(findings: list[Finding]) -> dict[str, int]:
    counts = {s.name: 0 for s in sorted(Severity, reverse=True)}
    for finding in findings:
        counts[finding.severity.name] += 1
    return counts
