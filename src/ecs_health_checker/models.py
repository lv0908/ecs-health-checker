"""Core data types shared by the collector, the checks and the reporters."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    """Finding severity. Higher value means more urgent."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls[value.strip().upper()]
        except KeyError as exc:
            choices = ", ".join(s.name.lower() for s in cls)
            raise ValueError(f"unknown severity {value!r} (choose from {choices})") from exc

    def __str__(self) -> str:  # pragma: no cover - trivial
        return self.name


@dataclass(frozen=True)
class Finding:
    """One problem found on one resource."""

    check_id: str
    title: str
    severity: Severity
    region: str
    resource_type: str
    resource: str
    detail: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.name
        return data


@dataclass
class LoadBalancerContext:
    """An Application or Network Load Balancer in front of one or more services."""

    arn: str
    name: str
    type: str
    scheme: str
    security_groups: list[dict[str, Any]] = field(default_factory=list)
    listeners: list[dict[str, Any]] = field(default_factory=list)
    attributes: dict[str, str] = field(default_factory=dict)
    region: str = ""


@dataclass
class ServiceContext:
    """An ECS service together with everything the checks need to judge it."""

    region: str
    cluster_name: str
    service: dict[str, Any]
    task_definition: dict[str, Any] | None
    security_groups: list[dict[str, Any]] = field(default_factory=list)
    load_balancers: list[LoadBalancerContext] = field(default_factory=list)

    @property
    def name(self) -> str:
        return f"{self.cluster_name}/{self.service.get('serviceName', '?')}"


@dataclass
class Inventory:
    """Everything collected from one or more regions."""

    clusters: list[dict[str, Any]] = field(default_factory=list)
    services: list[ServiceContext] = field(default_factory=list)
    task_definitions: dict[str, dict[str, Any]] = field(default_factory=dict)
    load_balancers: dict[str, LoadBalancerContext] = field(default_factory=dict)
    regions: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def merge(self, other: Inventory) -> None:
        self.clusters.extend(other.clusters)
        self.services.extend(other.services)
        self.task_definitions.update(other.task_definitions)
        self.load_balancers.update(other.load_balancers)
        self.regions.extend(r for r in other.regions if r not in self.regions)
        self.warnings.extend(other.warnings)
