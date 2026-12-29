"""A guard that makes AWS clients read-only.

Every boto3 client the scanner uses is wrapped in :class:`ReadOnlyClient`.
Only API operations whose names start with ``describe_``, ``list_`` or
``get_`` can be called, so a bug or a future change can never create,
modify or delete anything in the scanned account. The IAM policy in
``iam/`` is the second layer of the same promise.
"""

from __future__ import annotations

from typing import Any

ALLOWED_PREFIXES = ("describe_", "list_", "get_")

# Client attributes that are not API calls and are safe to pass through.
_PASSTHROUGH = {"meta", "exceptions", "can_paginate"}

# Helpers that start with an allowed prefix but are not read-only API calls.
_BLOCKED = {"generate_presigned_url", "generate_presigned_post", "get_waiter"}


class ReadOnlyViolation(RuntimeError):
    """Raised when code tries to call a write operation."""


def is_read_only(operation: str) -> bool:
    return operation.startswith(ALLOWED_PREFIXES) and operation not in _BLOCKED


class ReadOnlyClient:
    """Wraps a boto3 client and refuses every non read-only operation."""

    def __init__(self, client: Any) -> None:
        self._client = client

    def __getattr__(self, name: str) -> Any:
        if name in _PASSTHROUGH or name.startswith("_"):
            return getattr(self._client, name)
        if name == "get_paginator":
            return self._get_paginator
        if not is_read_only(name):
            raise ReadOnlyViolation(f"blocked non read-only AWS call: {name}")
        return getattr(self._client, name)

    def _get_paginator(self, operation: str) -> Any:
        if not is_read_only(operation):
            raise ReadOnlyViolation(f"blocked non read-only AWS paginator: {operation}")
        return self._client.get_paginator(operation)
