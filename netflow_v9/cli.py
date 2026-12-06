"""Command-line entry point for offline NetFlow v9 lifecycle replay."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from .event_io import load_events
from .state_machine import process_events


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
        "--strict",
        action="store_true",
        help="Exit with status 3 when event errors or unparsable records are present",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        events = load_events(args.events)
        report = process_events(events)
    except (OSError, ValueError, KeyError) as exc:
        print("error: {}".format(exc), file=sys.stderr)
        return 2

    rendered = json.dumps(report, ensure_ascii=False, indent=2, sort_keys=False)
    if args.output:
        Path(args.output).write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)

    if args.strict and (report["event_errors"] or report["summary"]["records_unparsable"]):
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
