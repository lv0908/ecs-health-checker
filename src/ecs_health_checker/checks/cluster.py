"""Checks on ECS clusters."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from ..models import Severity
from .registry import Hit, check


@check(
    id="ECS-CL-001",
    title="Container Insights is off",
    severity=Severity.LOW,
    scope="cluster",
    rationale=(
        "Container Insights sends per-task CPU, memory and network metrics to "
        "CloudWatch. Without it, finding a struggling task is guesswork."
    ),
    remediation=(
        "Enable it: `aws ecs update-cluster-settings --cluster NAME "
        "--settings name=containerInsights,value=enabled`."
    ),
)
def container_insights(cluster: dict[str, Any]) -> Iterator[Hit]:
    settings = {s.get("name"): s.get("value") for s in cluster.get("settings", [])}
    if settings.get("containerInsights") not in {"enabled", "enhanced"}:
        yield Hit("containerInsights is not enabled")
