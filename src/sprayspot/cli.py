"""Command-line interface for sprayspot."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from sprayspot import __version__
from sprayspot.detect import analyze
from sprayspot.models import DetectionConfig, SignInEvent
from sprayspot.parse import LOG_TYPES, ParseError, load_events, parse_text
from sprayspot.report import render_json, render_text
from sprayspot.sigma import render_sigma_documents


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sprayspot",
        description="Detect password spraying in Microsoft Entra ID and Okta sign-in logs.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument(
        "logs",
        nargs="*",
        metavar="LOG",
        help="Sign-in log files (JSON, NDJSON, or CSV). Reads stdin when omitted. Use - for stdin.",
    )
    parser.add_argument(
        "--log-type",
        "--source",
        dest="log_type",
        choices=LOG_TYPES,
        default="auto",
        help="Log format. auto inspects field names in each file.",
    )
    parser.add_argument(
        "--window-minutes",
        type=int,
        default=DetectionConfig.window_minutes,
        metavar="N",
        help="Sliding window length in minutes.",
    )
    parser.add_argument(
        "--min-accounts",
        type=int,
        default=DetectionConfig.min_accounts,
        metavar="N",
        help="Minimum distinct accounts one source must target inside the window.",
    )
    parser.add_argument(
        "--max-attempts-per-account",
        type=int,
        default=DetectionConfig.max_attempts_per_account,
        metavar="N",
        help=(
            "Maximum failed attempts against any one account inside a qualifying "
            "window. Higher bursts are treated as brute force, not spraying."
        ),
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Print the report as JSON.",
    )
    parser.add_argument(
        "--emit-sigma",
        action="store_true",
        help="Print a Sigma rule for the active thresholds and exit.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"sprayspot {__version__}",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run the CLI and return a process status code."""

    parser = build_parser()
    args = parser.parse_args(argv)
    config = DetectionConfig(
        window_minutes=args.window_minutes,
        min_accounts=args.min_accounts,
        max_attempts_per_account=args.max_attempts_per_account,
    )
    for name, value in (
        ("--window-minutes", config.window_minutes),
        ("--min-accounts", config.min_accounts),
        ("--max-attempts-per-account", config.max_attempts_per_account),
    ):
        if value <= 0:
            parser.error(f"{name} must be a positive integer")
    if args.as_json and args.emit_sigma:
        parser.error("--json and --emit-sigma cannot be combined")
    if args.emit_sigma:
        sys.stdout.write(render_sigma_documents(config, args.log_type))
        return 0
    try:
        events, files_read = _read_inputs(args.logs, args.log_type)
    except ParseError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    result = analyze(events, config, files_read=files_read)
    sys.stdout.write(render_json(result) if args.as_json else render_text(result))
    return 0


def _read_inputs(logs: list[str], log_type: str) -> tuple[list[SignInEvent], int]:
    if not logs:
        return parse_text(sys.stdin.read(), log_type, label="stdin"), 1
    events = []
    for item in logs:
        if item == "-":
            events.extend(parse_text(sys.stdin.read(), log_type, label="stdin"))
            continue
        path = Path(item)
        if not path.is_file():
            raise ParseError(f"{item}: not a file")
        events.extend(load_events(path, log_type))
    return events, len(logs)


if __name__ == "__main__":
    raise SystemExit(main())
