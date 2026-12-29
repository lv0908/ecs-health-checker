import pytest

from ecs_health_checker.checks.helpers import (
    classify_env_var,
    image_reference,
    redacted,
    world_open_rules,
)
from ecs_health_checker.models import Severity

# Built from parts so secret scanners don't flag this file.
FAKE_AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"


@pytest.mark.parametrize(
    ("name", "value", "severity"),
    [
        ("DB_PASSWORD", "hunter2", Severity.HIGH),
        ("api_key", "abc123", Severity.HIGH),
        ("CLIENT_SECRET", "xyz", Severity.HIGH),
        ("ANYTHING", FAKE_AWS_KEY, Severity.CRITICAL),
        ("DATABASE_URL", "postgres://app:s3cret@db:5432/app", Severity.CRITICAL),
        ("CERT", "-----BEGIN RSA PRIVATE KEY-----\nabc", Severity.CRITICAL),
    ],
)
def test_secret_detected(name, value, severity):
    match = classify_env_var(name, value)
    assert match is not None
    assert match.severity == severity


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("DB_PASSWORD_ARN", "arn:aws:secretsmanager:eu-west-1:1:secret:x"),
        ("SECRET_NAME", "prod/db"),
        ("TOKEN_URL", "https://auth.example.com/token"),
        ("PASSWORD_MIN_LENGTH", "12"),
        ("DB_PASSWORD", ""),
        ("DB_PASSWORD", "{{resolve:secretsmanager:db}}"),
        ("AUTH_ENABLED", "true"),
        ("LOG_LEVEL", "debug"),
        ("DATABASE_URL", "postgres://db:5432/app"),
    ],
)
def test_not_a_secret(name, value):
    assert classify_env_var(name, value) is None


def test_redacted_never_contains_value():
    assert "hunter2" not in redacted("hunter2")
    assert redacted("hunter2") == "<redacted, 7 chars>"


@pytest.mark.parametrize(
    ("image", "tag", "digest"),
    [
        ("nginx", None, None),
        ("nginx:latest", "latest", None),
        ("public.ecr.aws/nginx/nginx:1.27", "1.27", None),
        ("localhost:5000/app", None, None),
        ("localhost:5000/app:v2", "v2", None),
        ("repo/app@sha256:abc", None, "sha256:abc"),
    ],
)
def test_image_reference(image, tag, digest):
    _, got_tag, got_digest = image_reference(image)
    assert (got_tag, got_digest) == (tag, digest)


def test_world_open_rules():
    groups = [
        {
            "GroupId": "sg-1",
            "IpPermissions": [
                {
                    "IpProtocol": "tcp",
                    "FromPort": 443,
                    "ToPort": 443,
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                },
                {
                    "IpProtocol": "tcp",
                    "FromPort": 22,
                    "ToPort": 22,
                    "IpRanges": [{"CidrIp": "10.0.0.0/8"}],
                },
                {"IpProtocol": "-1", "Ipv6Ranges": [{"CidrIpv6": "::/0"}]},
            ],
        }
    ]
    rules = world_open_rules(groups)
    assert len(rules) == 2
    assert rules[0].web_only and rules[0].ports == "port 443"
    assert rules[1].all_ports and not rules[1].web_only
