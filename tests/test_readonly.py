import ast
import pathlib

import pytest

from ecs_health_checker.readonly import ReadOnlyClient, ReadOnlyViolation, is_read_only

SRC = pathlib.Path(__file__).resolve().parents[1] / "src" / "ecs_health_checker"


class FakeClient:
    meta = "meta"

    def describe_services(self):
        return "ok"

    def create_service(self):  # pragma: no cover - must never be reached
        raise AssertionError("write call reached the client")

    def get_paginator(self, name):
        return f"paginator:{name}"


def test_read_calls_pass_through():
    client = ReadOnlyClient(FakeClient())
    assert client.describe_services() == "ok"
    assert client.get_paginator("list_services") == "paginator:list_services"
    assert client.meta == "meta"


@pytest.mark.parametrize(
    "name",
    [
        "create_service",
        "delete_cluster",
        "update_service",
        "put_account_setting",
        "generate_presigned_url",
    ],
)
def test_write_calls_are_blocked(name):
    client = ReadOnlyClient(FakeClient())
    with pytest.raises(ReadOnlyViolation):
        getattr(client, name)


def test_write_paginator_is_blocked():
    with pytest.raises(ReadOnlyViolation):
        ReadOnlyClient(FakeClient()).get_paginator("create_things")


def test_source_only_calls_read_only_operations():
    """Every AWS call written in the source must be Describe/List/Get."""
    clients = {"ecs", "ec2", "elbv2"}
    for path in SRC.rglob("*.py"):
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            if not isinstance(node, ast.Attribute):
                continue
            target = node.value
            # Matches self.ecs.<op>, ecs.<op>, etc.
            owner = (
                target.attr if isinstance(target, ast.Attribute) else getattr(target, "id", None)
            )
            if owner in clients and not node.attr.startswith("_") and node.attr != "get_paginator":
                assert is_read_only(node.attr), f"{path.name}: {owner}.{node.attr}"
