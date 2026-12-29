"""Output formats: a terminal table, JSON and Markdown."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from . import __version__
from .engine import summarize
from .models import Finding, Inventory, Severity

COLORS = {
    Severity.CRITICAL: "\033[1;35m",
    Severity.HIGH: "\033[1;31m",
    Severity.MEDIUM: "\033[33m",
    Severity.LOW: "\033[36m",
    Severity.INFO: "\033[2m",
}
RESET = "\033[0m"


def _scope_line(inventory: Inventory) -> str:
    return (
        f"Scanned {len(inventory.clusters)} cluster(s), {len(inventory.services)} service(s), "
        f"{len(inventory.task_definitions)} task definition(s) and "
        f"{len(inventory.load_balancers)} load balancer(s) in "
        f"{', '.join(inventory.regions) or 'no regions'}."
    )


def _summary_line(findings: list[Finding]) -> str:
    counts = summarize(findings)
    parts = [f"{count} {name.lower()}" for name, count in counts.items() if count]
    return f"{len(findings)} finding(s): {', '.join(parts)}." if findings else "No findings."


def render_table(findings: list[Finding], inventory: Inventory, color: bool = False) -> str:
    headers = ["SEVERITY", "CHECK", "REGION", "RESOURCE", "DETAIL"]
    rows = [
        [f.severity.name, f.check_id, f.region, f"{f.resource_type}/{f.resource}", f.detail]
        for f in findings
    ]
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row[:-1]):
            widths[i] = max(widths[i], len(cell))

    def fmt(cells: list[str], severity: Severity | None = None) -> str:
        padded = [cells[i].ljust(widths[i]) for i in range(len(cells) - 1)] + [cells[-1]]
        if color and severity is not None:
            padded[0] = f"{COLORS[severity]}{padded[0]}{RESET}"
        return "  ".join(padded).rstrip()

    lines = [_scope_line(inventory), ""]
    if rows:
        lines.append(fmt(headers))
        lines.append(fmt(["-" * w for w in widths[:-1]] + ["-" * len(headers[-1])]))
        lines.extend(fmt(row, f.severity) for row, f in zip(rows, findings))
        lines.append("")
    lines.append(_summary_line(findings))
    for warning in inventory.warnings:
        lines.append(f"warning: {warning}")
    return "\n".join(lines) + "\n"


def render_json(findings: list[Finding], inventory: Inventory) -> str:
    payload: dict[str, Any] = {
        "tool": "ecs-health-checker",
        "version": __version__,
        "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "regions": inventory.regions,
        "scanned": {
            "clusters": len(inventory.clusters),
            "services": len(inventory.services),
            "task_definitions": len(inventory.task_definitions),
            "load_balancers": len(inventory.load_balancers),
        },
        "summary": summarize(findings),
        "findings": [f.to_dict() for f in findings],
        "warnings": inventory.warnings,
    }
    return json.dumps(payload, indent=2) + "\n"


def _md(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def render_markdown(findings: list[Finding], inventory: Inventory) -> str:
    lines = ["## ECS health check", "", _scope_line(inventory), "", _summary_line(findings), ""]
    if findings:
        lines += [
            "| Severity | Check | Region | Resource | Detail |",
            "|---|---|---|---|---|",
        ]
        for f in findings:
            lines.append(
                f"| {f.severity.name} | {f.check_id} | {f.region} | "
                f"`{_md(f.resource_type)}/{_md(f.resource)}` | {_md(f.detail)} |"
            )
        lines.append("")
    for warning in inventory.warnings:
        lines.append(f"> warning: {_md(warning)}")
    return "\n".join(lines).rstrip() + "\n"


RENDERERS = {"table": render_table, "json": render_json, "markdown": render_markdown}
