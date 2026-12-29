"""Shared helpers: secret detection, security group rules and image tags."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from ..models import Severity

# ----------------------------------------------------------------- secrets
SECRET_NAME = re.compile(
    r"(PASS(WORD|WD)?|SECRET|TOKEN|API[_-]?KEY|PRIVATE[_-]?KEY|ACCESS[_-]?KEY|"
    r"CREDENTIAL|CLIENT[_-]?SECRET|CONN(ECTION)?[_-]?STR(ING)?|AUTH[_-]?KEY|SIGNING[_-]?KEY)",
    re.IGNORECASE,
)

# Names that contain a secret-like word but hold a pointer or a setting.
NON_SECRET_SUFFIX = re.compile(
    r"[_-](ARN|URL|URI|ENDPOINT|PATH|FILE|NAME|REGION|ID|LENGTH|ENABLED|TTL|EXPIRY|"
    r"EXPIRES|TIMEOUT|HEADER|TYPE|VERSION|SIZE|PARAM|PARAMETER)$",
    re.IGNORECASE,
)

# Values that are references to a secret store, not the secret itself.
REFERENCE_VALUE = re.compile(r"^(arn:aws|\{\{resolve:|\$\{|ssm:|secretsmanager:)", re.IGNORECASE)

KNOWN_SECRET_VALUES: list[tuple[str, re.Pattern[str]]] = [
    ("AWS access key ID", re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("GitHub token", re.compile(r"\b(ghp|gho|ghs|ghu|github_pat)_[A-Za-z0-9_]{20,}")),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("Stripe live key", re.compile(r"\b[rs]k_live_[A-Za-z0-9]{16,}")),
    ("credentials in a URL", re.compile(r"[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@", re.IGNORECASE)),
]


@dataclass(frozen=True)
class SecretMatch:
    reason: str
    severity: Severity


def classify_env_var(name: str, value: str | None) -> SecretMatch | None:
    """Decide whether a plaintext environment variable looks like a secret.

    The value is only inspected, never returned, so callers cannot leak it.
    """
    value = (value or "").strip()
    if not value or REFERENCE_VALUE.match(value):
        return None

    for label, pattern in KNOWN_SECRET_VALUES:
        if pattern.search(value):
            return SecretMatch(f"value looks like a {label}", Severity.CRITICAL)

    if SECRET_NAME.search(name) and not NON_SECRET_SUFFIX.search(name):
        if value.lower() in {"true", "false", "none", "null", "0", "1"}:
            return None
        return SecretMatch("name suggests a secret", Severity.HIGH)
    return None


def redacted(value: str | None) -> str:
    return f"<redacted, {len(value or '')} chars>"


# --------------------------------------------------------- security groups
WORLD_CIDRS = {"0.0.0.0/0", "::/0"}
WEB_PORTS = {80, 443}


@dataclass(frozen=True)
class OpenRule:
    group_id: str
    protocol: str
    from_port: int | None
    to_port: int | None
    cidr: str

    @property
    def all_ports(self) -> bool:
        return self.protocol == "-1" or (
            self.from_port in (None, 0, -1) and self.to_port in (None, 65535, -1)
        )

    @property
    def ports(self) -> str:
        if self.all_ports:
            return "all ports"
        if self.from_port == self.to_port:
            return f"port {self.from_port}"
        return f"ports {self.from_port}-{self.to_port}"

    @property
    def web_only(self) -> bool:
        """True when the rule opens only HTTP or HTTPS."""
        if self.all_ports or self.from_port is None or self.to_port is None:
            return False
        return all(p in WEB_PORTS for p in range(self.from_port, self.to_port + 1))

    def describe(self) -> str:
        proto = "all protocols" if self.protocol == "-1" else self.protocol.upper()
        return f"{self.group_id} allows {proto} {self.ports} from {self.cidr}"


def world_open_rules(groups: list[dict[str, Any]]) -> list[OpenRule]:
    """Inbound rules that accept traffic from anywhere on the internet."""
    rules: list[OpenRule] = []
    for group in groups:
        for perm in group.get("IpPermissions", []):
            cidrs = [r.get("CidrIp") for r in perm.get("IpRanges", [])]
            cidrs += [r.get("CidrIpv6") for r in perm.get("Ipv6Ranges", [])]
            for cidr in cidrs:
                if cidr in WORLD_CIDRS:
                    rules.append(
                        OpenRule(
                            group_id=group.get("GroupId", "?"),
                            protocol=str(perm.get("IpProtocol", "-1")),
                            from_port=perm.get("FromPort"),
                            to_port=perm.get("ToPort"),
                            cidr=cidr,
                        )
                    )
    return rules


# ------------------------------------------------------------------ images
def image_reference(image: str) -> tuple[str, str | None, str | None]:
    """Split an image into (repository, tag, digest)."""
    digest = None
    if "@" in image:
        image, digest = image.split("@", 1)
    last = image.rsplit("/", 1)[-1]
    tag = None
    if ":" in last:
        repo_part, tag = last.rsplit(":", 1)
        image = image[: len(image) - len(last)] + repo_part
    return image, tag, digest


def container_label(container: dict[str, Any]) -> str:
    return f"container '{container.get('name', '?')}'"
