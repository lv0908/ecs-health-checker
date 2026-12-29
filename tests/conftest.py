import os

import pytest

# Make sure no test can ever reach a real AWS account.
os.environ["AWS_ACCESS_KEY_ID"] = "testing"
os.environ["AWS_SECRET_ACCESS_KEY"] = "testing"
os.environ["AWS_SESSION_TOKEN"] = "testing"
os.environ["AWS_DEFAULT_REGION"] = "eu-west-1"
os.environ.pop("AWS_PROFILE", None)

REGION = "eu-west-1"


def container(**overrides):
    """A container definition that passes every check unless overridden."""
    base = {
        "name": "app",
        "image": "123456789012.dkr.ecr.eu-west-1.amazonaws.com/app@sha256:" + "a" * 64,
        "essential": True,
        "user": "1000",
        "readonlyRootFilesystem": True,
        "healthCheck": {"command": ["CMD-SHELL", "curl -f http://localhost/health"]},
        "logConfiguration": {"logDriver": "awslogs", "options": {}},
        "environment": [],
    }
    base.update(overrides)
    return base


def task_definition(*containers, **overrides):
    base = {
        "taskDefinitionArn": f"arn:aws:ecs:{REGION}:123456789012:task-definition/app:1",
        "family": "app",
        "revision": 1,
        "networkMode": "awsvpc",
        "containerDefinitions": list(containers) or [container()],
    }
    base.update(overrides)
    return base


@pytest.fixture
def clean_container():
    return container()
