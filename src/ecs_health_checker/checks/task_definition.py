"""Checks on task definitions (one finding per container where it applies)."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from ..models import Severity
from .helpers import classify_env_var, container_label, image_reference, redacted
from .registry import Hit, check

DANGEROUS_CAPABILITIES = {"ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_MODULE", "SYS_RAWIO", "SYS_PTRACE"}


def _containers(task_definition: dict[str, Any]) -> list[dict[str, Any]]:
    return list(task_definition.get("containerDefinitions", []))


@check(
    id="ECS-TD-001",
    title="Secret stored as a plaintext environment variable",
    severity=Severity.HIGH,
    scope="task_definition",
    rationale=(
        "Plaintext environment variables are visible to anyone who can call "
        "DescribeTaskDefinition, appear in the console and in Terraform state, and "
        "stay in every old revision of the task definition."
    ),
    remediation=(
        "Move the value to AWS Secrets Manager or SSM Parameter Store and reference it "
        "with the container's `secrets` block, then rotate the exposed value."
    ),
)
def plaintext_secrets(task_definition: dict[str, Any]) -> Iterator[Hit]:
    for container in _containers(task_definition):
        for env in container.get("environment", []):
            name = env.get("name", "")
            match = classify_env_var(name, env.get("value"))
            if match:
                yield Hit(
                    f"{container_label(container)}: {name}={redacted(env.get('value'))} "
                    f"({match.reason})",
                    match.severity,
                )


@check(
    id="ECS-TD-002",
    title="Container has no log configuration",
    severity=Severity.MEDIUM,
    scope="task_definition",
    rationale=(
        "Without a log driver the container's output is lost when the task stops, "
        "which makes incidents and security events impossible to investigate."
    ),
    remediation="Add a `logConfiguration` using the `awslogs` driver (or FireLens).",
)
def missing_logs(task_definition: dict[str, Any]) -> Iterator[Hit]:
    for container in _containers(task_definition):
        if not container.get("logConfiguration", {}).get("logDriver"):
            yield Hit(f"{container_label(container)} has no logConfiguration")


@check(
    id="ECS-TD-003",
    title="Container runs in privileged mode",
    severity=Severity.HIGH,
    scope="task_definition",
    rationale="A privileged container has near-root access to the host it runs on.",
    remediation="Remove `privileged: true`. Grant only the specific capabilities needed.",
)
def privileged(task_definition: dict[str, Any]) -> Iterator[Hit]:
    for container in _containers(task_definition):
        if container.get("privileged") is True:
            yield Hit(f"{container_label(container)} is privileged")


@check(
    id="ECS-TD-004",
    title="Container runs as root",
    severity=Severity.MEDIUM,
    scope="task_definition",
    rationale=(
        "If an attacker breaks into a container that runs as root, they have full "
        "control inside it, which makes escaping to other resources easier."
    ),
    remediation=(
        "Set `user` to a non-root UID (for example `1000`) in the task definition, "
        "or add a `USER` line to the Dockerfile."
    ),
)
def runs_as_root(task_definition: dict[str, Any]) -> Iterator[Hit]:
    for container in _containers(task_definition):
        user = str(container.get("user", "")).strip()
        if user in {"root", "0"} or user.startswith(("root:", "0:")):
            yield Hit(f"{container_label(container)} sets user '{user}'")
        elif not user:
            yield Hit(
                f"{container_label(container)} has no user set, so it runs as the "
                "image default (often root)",
                Severity.LOW,
            )


@check(
    id="ECS-TD-005",
    title="Root filesystem is writable",
    severity=Severity.LOW,
    scope="task_definition",
    rationale=(
        "A read-only root filesystem stops an attacker from changing binaries or "
        "dropping tools inside the container."
    ),
    remediation=(
        "Set `readonlyRootFilesystem: true` and mount a volume for any path the app "
        "must write to (for example /tmp)."
    ),
)
def writable_root_fs(task_definition: dict[str, Any]) -> Iterator[Hit]:
    for container in _containers(task_definition):
        if container.get("readonlyRootFilesystem") is not True:
            yield Hit(f"{container_label(container)} does not set readonlyRootFilesystem")


@check(
    id="ECS-TD-006",
    title="Essential container has no health check",
    severity=Severity.LOW,
    scope="task_definition",
    rationale=(
        "Without a container health check ECS only knows whether the process is "
        "running, not whether it works, so a hung app keeps receiving traffic."
    ),
    remediation="Add a `healthCheck` command (for example `curl -f http://localhost/health`).",
)
def missing_health_check(task_definition: dict[str, Any]) -> Iterator[Hit]:
    for container in _containers(task_definition):
        if container.get("essential", True) and not container.get("healthCheck"):
            yield Hit(f"{container_label(container)} has no healthCheck")


@check(
    id="ECS-TD-007",
    title="Image is not pinned",
    severity=Severity.MEDIUM,
    scope="task_definition",
    rationale=(
        "Tags such as `latest` can point to a different image tomorrow, so a "
        "redeploy can ship untested code. Only a digest is truly immutable."
    ),
    remediation=(
        "Use a version tag at minimum, and pin by digest (`image@sha256:...`) for production."
    ),
)
def unpinned_image(task_definition: dict[str, Any]) -> Iterator[Hit]:
    for container in _containers(task_definition):
        image = container.get("image", "")
        _, tag, digest = image_reference(image)
        if digest:
            continue
        if tag in (None, "latest"):
            yield Hit(f"{container_label(container)} uses '{image}' (latest or no tag)")
        else:
            yield Hit(
                f"{container_label(container)} uses tag '{tag}' without a digest", Severity.INFO
            )


@check(
    id="ECS-TD-008",
    title="Container adds Linux capabilities",
    severity=Severity.MEDIUM,
    scope="task_definition",
    rationale="Extra kernel capabilities widen what a compromised container can do.",
    remediation="Remove capabilities from `linuxParameters.capabilities.add` unless required.",
)
def added_capabilities(task_definition: dict[str, Any]) -> Iterator[Hit]:
    for container in _containers(task_definition):
        added = container.get("linuxParameters", {}).get("capabilities", {}).get("add", [])
        if not added:
            continue
        dangerous = sorted(c for c in added if c.upper() in DANGEROUS_CAPABILITIES)
        severity = Severity.HIGH if dangerous else None
        yield Hit(f"{container_label(container)} adds {', '.join(sorted(added))}", severity)


@check(
    id="ECS-TD-009",
    title="Task shares host namespaces",
    severity=Severity.HIGH,
    scope="task_definition",
    rationale=(
        "Host network, PID or IPC mode removes the isolation between the task and "
        "the host and every other task on it."
    ),
    remediation="Use the `awsvpc` network mode and leave pidMode and ipcMode unset.",
)
def host_namespaces(task_definition: dict[str, Any]) -> Iterator[Hit]:
    shared = []
    if task_definition.get("networkMode") == "host":
        shared.append("networkMode=host")
    for key in ("pidMode", "ipcMode"):
        if task_definition.get(key) == "host":
            shared.append(f"{key}=host")
    if shared:
        yield Hit(f"task definition uses {', '.join(shared)}")
