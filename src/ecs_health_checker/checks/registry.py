"""The check registry.

A check is a small function decorated with :func:`check`. It receives one
resource (a task definition, a service, a load balancer or a cluster) and
yields :class:`Hit` objects. The engine turns each hit into a
:class:`~ecs_health_checker.models.Finding`.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any

from ..models import Severity

SCOPES = ("task_definition", "service", "load_balancer", "cluster")


@dataclass(frozen=True)
class Hit:
    """A single result from a check. ``severity`` overrides the default."""

    detail: str
    severity: Severity | None = None


CheckFunc = Callable[[Any], Iterator[Hit]]


@dataclass(frozen=True)
class Check:
    id: str
    title: str
    severity: Severity
    scope: str
    rationale: str
    remediation: str
    func: CheckFunc


REGISTRY: dict[str, Check] = {}


def check(
    *,
    id: str,
    title: str,
    severity: Severity,
    scope: str,
    rationale: str,
    remediation: str,
) -> Callable[[CheckFunc], CheckFunc]:
    if scope not in SCOPES:
        raise ValueError(f"unknown scope {scope!r}")

    def decorator(func: CheckFunc) -> CheckFunc:
        if id in REGISTRY:
            raise ValueError(f"duplicate check id {id}")
        REGISTRY[id] = Check(id, title, severity, scope, rationale, remediation, func)
        return func

    return decorator


def all_checks() -> list[Check]:
    return sorted(REGISTRY.values(), key=lambda c: c.id)
