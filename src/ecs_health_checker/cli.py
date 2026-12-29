"""Command line interface.

Exit codes:
    0  scan finished and no finding reached --fail-on
    1  at least one finding at or above --fail-on
    2  the scan could not run (bad arguments, no credentials, access denied)
"""

from __future__ import annotations

import argparse
import os
import sys
import textwrap
from typing import Any

from . import __version__
from .checks import all_checks
from .models import Inventory, Severity

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2

SEVERITY_CHOICES = [s.name.lower() for s in Severity]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ecs-health-checker",
        description="Read-only security and reliability checks for AWS ECS Fargate services.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(
            """\
            examples:
              ecs-health-checker --region eu-west-1
              ecs-health-checker --profile audit --all-regions --output json
              ecs-health-checker --cluster web --fail-on high   # for CI pipelines
            """
        ),
    )
    parser.add_argument("--profile", help="AWS CLI profile to use (default: standard AWS chain)")
    parser.add_argument(
        "--region",
        action="append",
        default=[],
        help="region to scan; repeat for several (default: the profile's region)",
    )
    parser.add_argument(
        "--all-regions", action="store_true", help="scan every region enabled in the account"
    )
    parser.add_argument(
        "--cluster",
        action="append",
        default=[],
        help="only scan this cluster name or ARN; repeat for several",
    )
    parser.add_argument(
        "--output", choices=["table", "json", "markdown"], default="table", help="output format"
    )
    parser.add_argument("--output-file", help="write the report to a file instead of stdout")
    parser.add_argument(
        "--min-severity",
        choices=SEVERITY_CHOICES,
        default="info",
        help="hide findings below this severity (default: info)",
    )
    parser.add_argument(
        "--fail-on",
        choices=SEVERITY_CHOICES,
        help="exit with code 1 if any finding is at or above this severity",
    )
    parser.add_argument(
        "--only", action="append", default=[], metavar="CHECK_ID", help="run only these checks"
    )
    parser.add_argument(
        "--skip", action="append", default=[], metavar="CHECK_ID", help="skip these checks"
    )
    parser.add_argument("--list-checks", action="store_true", help="list every check and exit")
    parser.add_argument("--no-color", action="store_true", help="disable colours in table output")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def _split(values: list[str]) -> list[str]:
    out: list[str] = []
    for value in values:
        out.extend(v.strip() for v in value.split(",") if v.strip())
    return out


def list_checks() -> str:
    lines = []
    for chk in all_checks():
        lines.append(f"{chk.id}  [{chk.severity.name}]  {chk.title}")
        lines.append(
            textwrap.fill(chk.rationale, width=88, initial_indent="    ", subsequent_indent="    ")
        )
    return "\n".join(lines) + "\n"


def _session(profile: str | None) -> Any:
    import boto3

    return boto3.Session(profile_name=profile)


def scan(session: Any, regions: list[str], clusters: list[str]) -> Inventory:
    from .collector import RegionCollector

    inventory = Inventory()
    for region in regions:
        inventory.merge(RegionCollector(session, region, clusters).collect())
    return inventory


def main(argv: list[str] | None = None, session: Any = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_checks:
        sys.stdout.write(list_checks())
        return EXIT_OK

    from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError

    from .collector import CollectionError, available_regions
    from .engine import run_checks, select_checks
    from .report import RENDERERS

    try:
        checks = select_checks(_split(args.only), _split(args.skip))
    except ValueError as exc:
        parser.error(str(exc))

    try:
        session = session or _session(args.profile)
        regions = _split(args.region)
        if args.all_regions:
            regions = available_regions(session)
        if not regions:
            default = session.region_name or os.environ.get("AWS_REGION")
            if not default:
                print("error: no region set; use --region or set AWS_REGION", file=sys.stderr)
                return EXIT_ERROR
            regions = [default]
        inventory = scan(session, regions, _split(args.cluster))
    except NoCredentialsError:
        print("error: no AWS credentials found (try `aws sso login` or --profile)", file=sys.stderr)
        return EXIT_ERROR
    except CollectionError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except (ClientError, BotoCoreError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    findings = run_checks(inventory, checks, Severity.parse(args.min_severity))

    renderer = RENDERERS[args.output]
    if args.output == "table":
        color = not args.no_color and not args.output_file and sys.stdout.isatty()
        color = color and "NO_COLOR" not in os.environ
        text = renderer(findings, inventory, color=color)
    else:
        text = renderer(findings, inventory)

    if args.output_file:
        with open(args.output_file, "w", encoding="utf-8") as handle:
            handle.write(text)
    else:
        sys.stdout.write(text)

    if args.fail_on:
        threshold = Severity.parse(args.fail_on)
        if any(f.severity >= threshold for f in findings):
            return EXIT_FINDINGS
    return EXIT_OK
