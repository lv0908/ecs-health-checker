"""Importing this package registers every check."""

from . import cluster, load_balancer, service, task_definition  # noqa: F401
from .registry import REGISTRY, Check, Hit, all_checks

__all__ = ["REGISTRY", "Check", "Hit", "all_checks"]
