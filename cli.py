#!/usr/bin/env python3
"""Command-line interface for the SSH & Auth Log Security Analyzer.

Examples:
    python cli.py --file sample_logs/auth_sample.log
    python cli.py --file sample_logs/credential_stuffing.log --export json
    python cli.py --file /var/log/auth.log --export csv --output alerts.csv
"""

from __future__ import annotations

import argparse
import json
import sys

from analyzer.db import export_alerts_csv, export_alerts_json
from analyzer.pipeline import analyze_text


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Parse an SSH auth.log file and print security alerts."
    )
    parser.add_argument(
        "--file",
        "-f",
        required=True,
        help="Path to an auth.log / sshd log file",
    )
    parser.add_argument(
        "--export",
        choices=("json", "csv"),
        help="Also write alerts in JSON or CSV format",
    )
    parser.add_argument(
        "--output",
        "-o",
        help="Export destination path (defaults to stdout after the summary)",
    )
    parser.add_argument(
        "--db",
        help="Optional SQLite path (defaults to data/analyzer.db)",
    )
    parser.add_argument(
        "--no-save",
        action="store_true",
        help="Analyze without writing results to SQLite",
    )
    return parser


def print_report(result: dict) -> None:
    summary = result["summary"]
    print(f"Source: {result['source_name']}")
    if result.get("run_id"):
        print(f"Run ID: {result['run_id']}")
    print(
        "Events: {total_events} | Failed: {failed_logins} | "
        "Successful: {successful_logins} | Unique attacking IPs: {unique_attacking_ips}".format(
            **summary
        )
    )
    print(
        "Alerts: {alert_count} "
        "(CRITICAL {critical_alerts}, HIGH {high_alerts}, "
        "MEDIUM {medium_alerts}, LOW {low_alerts})".format(**summary)
    )
    print()

    if not result["alerts"]:
        print("No alerts generated.")
        return

    for alert in result["alerts"]:
        print(f"[{alert['severity']}] {alert['title']}")
        print(f"  {alert['explanation']}")
        print()


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    try:
        with open(args.file, encoding="utf-8", errors="replace") as handle:
            text = handle.read()
    except OSError as exc:
        print(f"Could not read {args.file}: {exc}", file=sys.stderr)
        return 1

    result = analyze_text(
        text,
        source_name=args.file,
        db_path=args.db,
        persist=not args.no_save,
    )
    print_report(result)

    if args.export:
        if args.no_save or not result.get("run_id"):
            if args.export == "json":
                payload = json.dumps(
                    {"summary": result["summary"], "alerts": result["alerts"]},
                    indent=2,
                    default=str,
                )
            else:
                print("CSV export requires a saved run. Re-run without --no-save.", file=sys.stderr)
                return 1
        elif args.export == "json":
            payload = export_alerts_json(result["run_id"], db_path=args.db)
        else:
            payload = export_alerts_csv(result["run_id"], db_path=args.db)

        if args.output:
            with open(args.output, "w", encoding="utf-8") as handle:
                handle.write(payload)
            print(f"Wrote {args.export.upper()} export to {args.output}")
        else:
            print(payload)

    return 0


if __name__ == "__main__":
    sys.exit(main())
