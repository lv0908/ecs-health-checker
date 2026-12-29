"""Collects ECS, EC2 and ELBv2 data from one region with read-only calls."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from typing import Any

from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError

from . import __version__
from .models import Inventory, LoadBalancerContext, ServiceContext
from .readonly import ReadOnlyClient

CLIENT_CONFIG = Config(
    retries={"mode": "adaptive", "max_attempts": 10},
    user_agent_extra=f"ecs-health-checker/{__version__}",
)


class CollectionError(RuntimeError):
    """A core call failed, so the region could not be scanned."""


def _chunks(items: list[Any], size: int) -> Iterator[list[Any]]:
    for start in range(0, len(items), size):
        yield items[start : start + size]


def _error_code(exc: ClientError) -> str:
    return exc.response.get("Error", {}).get("Code", "Unknown")


class RegionCollector:
    """Reads everything the checks need from a single AWS region."""

    def __init__(self, session: Any, region: str, cluster_filter: Iterable[str] | None = None):
        self.region = region
        self.cluster_filter = set(cluster_filter or [])
        self.ecs = ReadOnlyClient(session.client("ecs", region_name=region, config=CLIENT_CONFIG))
        self.ec2 = ReadOnlyClient(session.client("ec2", region_name=region, config=CLIENT_CONFIG))
        self.elbv2 = ReadOnlyClient(
            session.client("elbv2", region_name=region, config=CLIENT_CONFIG)
        )
        self.inventory = Inventory(regions=[region])
        self._sg_cache: dict[str, dict[str, Any]] = {}

    # ------------------------------------------------------------------ helpers
    def _warn(self, message: str) -> None:
        self.inventory.warnings.append(f"[{self.region}] {message}")

    def _optional(self, what: str, func: Any, **kwargs: Any) -> dict[str, Any] | None:
        """Run a call whose failure should not stop the scan."""
        try:
            return func(**kwargs)
        except ClientError as exc:
            self._warn(f"could not {what}: {_error_code(exc)}")
        except BotoCoreError as exc:
            self._warn(f"could not {what}: {exc}")
        return None

    # --------------------------------------------------------------------- main
    def collect(self) -> Inventory:
        try:
            cluster_arns = self._list_clusters()
            clusters = self._describe_clusters(cluster_arns)
        except ClientError as exc:
            raise CollectionError(
                f"[{self.region}] could not list ECS clusters: {_error_code(exc)}"
            ) from exc
        except NoCredentialsError:
            raise
        except BotoCoreError as exc:
            raise CollectionError(f"[{self.region}] could not list ECS clusters: {exc}") from exc

        self.inventory.clusters.extend(clusters)
        for cluster in clusters:
            self._collect_cluster(cluster)
        return self.inventory

    def _list_clusters(self) -> list[str]:
        arns: list[str] = []
        for page in self.ecs.get_paginator("list_clusters").paginate():
            arns.extend(page.get("clusterArns", []))
        if self.cluster_filter:
            arns = [
                arn
                for arn in arns
                if arn in self.cluster_filter or arn.rsplit("/", 1)[-1] in self.cluster_filter
            ]
        return arns

    def _describe_clusters(self, arns: list[str]) -> list[dict[str, Any]]:
        clusters: list[dict[str, Any]] = []
        for chunk in _chunks(arns, 100):
            response = self.ecs.describe_clusters(clusters=chunk, include=["SETTINGS"])
            for cluster in response.get("clusters", []):
                cluster["_region"] = self.region
                clusters.append(cluster)
        return clusters

    def _collect_cluster(self, cluster: dict[str, Any]) -> None:
        cluster_arn = cluster["clusterArn"]
        cluster_name = cluster.get("clusterName", cluster_arn.rsplit("/", 1)[-1])

        service_arns: list[str] = []
        try:
            for page in self.ecs.get_paginator("list_services").paginate(cluster=cluster_arn):
                service_arns.extend(page.get("serviceArns", []))
        except ClientError as exc:
            self._warn(f"could not list services in {cluster_name}: {_error_code(exc)}")
            return

        for chunk in _chunks(service_arns, 10):
            response = self._optional(
                f"describe services in {cluster_name}",
                self.ecs.describe_services,
                cluster=cluster_arn,
                services=chunk,
            )
            for service in (response or {}).get("services", []):
                self._collect_service(cluster_name, service)

    def _collect_service(self, cluster_name: str, service: dict[str, Any]) -> None:
        task_definition = self._task_definition(service.get("taskDefinition"))
        context = ServiceContext(
            region=self.region,
            cluster_name=cluster_name,
            service=service,
            task_definition=task_definition,
            security_groups=self._security_groups(_service_security_group_ids(service)),
            load_balancers=self._load_balancers(service),
        )
        self.inventory.services.append(context)

    # ---------------------------------------------------------- task definition
    def _task_definition(self, arn: str | None) -> dict[str, Any] | None:
        if not arn:
            return None
        if arn in self.inventory.task_definitions:
            return self.inventory.task_definitions[arn]
        response = self._optional(
            f"describe task definition {arn.rsplit('/', 1)[-1]}",
            self.ecs.describe_task_definition,
            taskDefinition=arn,
        )
        if not response:
            return None
        task_definition = response["taskDefinition"]
        self.inventory.task_definitions[arn] = task_definition
        return task_definition

    # --------------------------------------------------------- security groups
    def _security_groups(self, group_ids: list[str]) -> list[dict[str, Any]]:
        missing = [gid for gid in group_ids if gid not in self._sg_cache]
        for chunk in _chunks(missing, 200):
            response = self._optional(
                "describe security groups", self.ec2.describe_security_groups, GroupIds=chunk
            )
            for group in (response or {}).get("SecurityGroups", []):
                self._sg_cache[group["GroupId"]] = group
        return [self._sg_cache[gid] for gid in group_ids if gid in self._sg_cache]

    # ----------------------------------------------------------- load balancers
    def _load_balancers(self, service: dict[str, Any]) -> list[LoadBalancerContext]:
        target_groups = [
            lb["targetGroupArn"]
            for lb in service.get("loadBalancers", [])
            if "targetGroupArn" in lb
        ]
        if not target_groups:
            return []

        response = self._optional(
            "describe target groups",
            self.elbv2.describe_target_groups,
            TargetGroupArns=target_groups,
        )
        lb_arns: list[str] = []
        for group in (response or {}).get("TargetGroups", []):
            for arn in group.get("LoadBalancerArns", []):
                if arn not in lb_arns:
                    lb_arns.append(arn)

        contexts: list[LoadBalancerContext] = []
        for arn in lb_arns:
            if arn not in self.inventory.load_balancers:
                context = self._describe_load_balancer(arn)
                if context is None:
                    continue
                self.inventory.load_balancers[arn] = context
            contexts.append(self.inventory.load_balancers[arn])
        return contexts

    def _describe_load_balancer(self, arn: str) -> LoadBalancerContext | None:
        response = self._optional(
            "describe load balancer", self.elbv2.describe_load_balancers, LoadBalancerArns=[arn]
        )
        if not response or not response.get("LoadBalancers"):
            return None
        lb = response["LoadBalancers"][0]

        listeners = self._optional(
            f"describe listeners for {lb['LoadBalancerName']}",
            self.elbv2.describe_listeners,
            LoadBalancerArn=arn,
        )
        attributes = self._optional(
            f"describe attributes for {lb['LoadBalancerName']}",
            self.elbv2.describe_load_balancer_attributes,
            LoadBalancerArn=arn,
        )
        return LoadBalancerContext(
            arn=arn,
            name=lb["LoadBalancerName"],
            type=lb.get("Type", "application"),
            scheme=lb.get("Scheme", "internet-facing"),
            security_groups=self._security_groups(lb.get("SecurityGroups", [])),
            listeners=(listeners or {}).get("Listeners", []),
            attributes={
                a["Key"]: a.get("Value", "") for a in (attributes or {}).get("Attributes", [])
            },
            region=self.region,
        )


def _service_security_group_ids(service: dict[str, Any]) -> list[str]:
    network = service.get("networkConfiguration", {}).get("awsvpcConfiguration", {})
    return list(network.get("securityGroups", []))


def available_regions(session: Any) -> list[str]:
    """Regions that are enabled for the account (read-only call)."""
    ec2 = ReadOnlyClient(session.client("ec2", config=CLIENT_CONFIG))
    response = ec2.describe_regions(AllRegions=False)
    return sorted(r["RegionName"] for r in response.get("Regions", []))
