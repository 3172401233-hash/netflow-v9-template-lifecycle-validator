"""Command-line entry point for offline NetFlow v9 lifecycle replay."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from .event_io import is_jsonl_source, iter_jsonl_file, load_events
from .state_machine import LifecycleProcessor, process_event_stream, process_events


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m netflow_v9.cli",
        description="Replay offline NetFlow v9 template lifecycle events and emit a validation report.",
    )
    parser.add_argument(
        "events",
        nargs="?",
        default="samples/events.json",
        help="JSON/JSONL event file (default: samples/events.json; use '-' for stdin)",
    )
    parser.add_argument("--output", "-o", help="Write JSON report to this path instead of stdout")
    parser.add_argument(
        "--profile",
        choices=("audit", "throughput"),
        default="audit",
        help="audit retains every record detail; throughput keeps aggregates and all failures with bounded parsed samples",
    )
    parser.add_argument(
        "--sample-limit",
        type=int,
        default=None,
        help="Number of parsed record details retained in throughput mode (default: 100)",
    )
    parser.add_argument(
        "--diagnostic-sample-limit",
        type=int,
        default=100,
        help="Maximum sample IDs and diagnostic previews retained for repeated lifecycle events",
    )
    parser.add_argument(
        "--stream",
        action="store_true",
        help="Stream a JSONL/NDJSON file line by line instead of loading the whole event list",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit with status 3 when event errors or unparsable records are present",
    )
    return parser


def write_report(report: dict, output: Optional[str]) -> None:
    if output:
        with Path(output).open("w", encoding="utf-8") as handle:
            json.dump(report, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
        return
    json.dump(report, sys.stdout, ensure_ascii=False, indent=2)
    sys.stdout.write("\n")


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        sample_limit = args.sample_limit
        if sample_limit is None:
            sample_limit = 100 if args.profile == "throughput" else 0
        record_mode = "aggregate" if args.profile == "throughput" else "full"
        diagnostic_sample_limit = max(0, args.diagnostic_sample_limit)

        if args.events != "-" and (args.stream or is_jsonl_source(args.events)):
            processor = LifecycleProcessor(
                record_mode=record_mode,
                sample_limit=sample_limit,
                diagnostic_sample_limit=diagnostic_sample_limit,
            )
            report = process_event_stream(
                iter_jsonl_file(args.events),
                processor=processor,
                diagnostic_sample_limit=diagnostic_sample_limit,
            )
        else:
            events = load_events(args.events)
            report = process_events(
                events,
                record_mode=record_mode,
                sample_limit=sample_limit,
                diagnostic_sample_limit=diagnostic_sample_limit,
            )
    except (OSError, ValueError, KeyError) as exc:
        print("error: {}".format(exc), file=sys.stderr)
        return 2

    write_report(report, args.output)

    if args.strict and (report["event_errors"] or report["summary"]["records_unparsable"]):
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
