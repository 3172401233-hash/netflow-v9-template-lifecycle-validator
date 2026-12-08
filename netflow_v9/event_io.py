"""Load offline event streams from JSON or JSONL files."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, List, TextIO, Union


def load_events(source: Union[str, Path, TextIO]) -> List[Dict[str, Any]]:
    """Load events from a JSON list, ``{"events": [...]}``, or JSONL.

    The CLI and sample replay only read local files or stdin; no network access
    is performed.
    """
    if hasattr(source, "read"):
        text = source.read()
        suffix = ""
    elif source == "-":
        text = sys.stdin.read()
        suffix = ".jsonl"
    else:
        path = Path(str(source))
        text = path.read_text(encoding="utf-8")
        suffix = path.suffix.lower()

    if suffix in (".jsonl", ".ndjson"):
        events = []
        for line_number, line in enumerate(text.splitlines(), start=1):
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError("invalid JSONL on line {}: {}".format(line_number, exc)) from exc
            if not isinstance(event, dict):
                raise ValueError("JSONL line {} must contain an event object".format(line_number))
            events.append(event)
        return events

    data = json.loads(text)
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in ("events", "messages", "items", "stream"):
            value = data.get(key)
            if isinstance(value, list):
                return value
        return [data]
    raise ValueError("event input must be a JSON list or an object containing an events list")


def iter_jsonl_events(text: str):
    for line_number, line in enumerate(text.splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError("invalid JSONL on line {}: {}".format(line_number, exc)) from exc
        if not isinstance(event, dict):
            raise ValueError("JSONL line {} must contain an event object".format(line_number))
        yield event


def iter_jsonl_file(path: Union[str, Path]):
    path = Path(str(path))
    with path.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError("invalid JSONL on line {}: {}".format(line_number, exc)) from exc
            if not isinstance(event, dict):
                raise ValueError("JSONL line {} must contain an event object".format(line_number))
            yield event


def is_jsonl_source(source: Union[str, Path]) -> bool:
    return Path(str(source)).suffix.lower() in (".jsonl", ".ndjson")
