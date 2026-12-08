import argparse
import json
import resource
import socket
import struct
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from netflow_v9.state_machine import LifecycleProcessor


OLD_FIELDS = [
    {"type": 1, "name": "IN_BYTES", "length": 4},
    {"type": 8, "name": "IPV4_SRC_ADDR", "length": 4},
    {"type": 11, "name": "L4_DST_PORT", "length": 2},
    {"type": 7, "name": "L4_SRC_PORT", "length": 2},
    {"type": 12, "name": "IPV4_DST_ADDR", "length": 4},
]

NEW_FIELDS = [
    {"type": 1, "name": "IN_BYTES", "length": 8},
    {"type": 4, "name": "PROTOCOL", "length": 1},
    {"type": 8, "name": "IPV4_SRC_ADDR", "length": 4},
    {"type": 12, "name": "IPV4_DST_ADDR", "length": 4},
    {"type": 7, "name": "L4_SRC_PORT", "length": 2},
    {"type": 11, "name": "L4_DST_PORT", "length": 2},
]


def old_record(index):
    byte_total = 1000 + index
    raw = (
        struct.pack(">I", byte_total)
        + socket.inet_aton("10.0.0.{}".format(1 + index % 250))
        + struct.pack(">HH", 80, 12345)
        + socket.inet_aton("10.0.0.2")
    )
    return raw, byte_total


def new_record(index):
    byte_total = 10_000_000 + index
    source_port = 443 if index % 2 == 0 else 8443
    raw = (
        byte_total.to_bytes(8, "big")
        + b"\x06"
        + socket.inet_aton("192.168.0.{}".format(1 + index % 254))
        + socket.inet_aton("192.168.1.2")
        + struct.pack(">HH", source_port, 8080)
    )
    return raw, byte_total, source_port


def run_validation(args):
    processor = LifecycleProcessor(
        record_mode=args.profile,
        sample_limit=args.sample_limit,
        diagnostic_sample_limit=args.diagnostic_sample_limit,
    )
    old_count = args.old_records
    new_count = args.records
    late_count = args.late_records if args.late_records is not None else new_count // 2
    after_count = new_count - late_count

    expected_old_bytes = 0
    expected_new_bytes = 0
    expected_port_443 = 0
    expected_port_8443 = 0

    started = time.perf_counter()
    processor.add_template(
        "stress-exporter", 1, 256, OLD_FIELDS,
        event_id="old-template", sequence=100, sys_uptime=1000,
    )
    for index in range(old_count):
        raw, byte_total = old_record(index)
        expected_old_bytes += byte_total
        processor.add_data(
            "stress-exporter", 1, 256, record=raw, record_id="old-{:06d}".format(index),
            event_id="old-data-{:06d}".format(index), sequence=101 + index, sys_uptime=1001 + index,
        )

    processor.restart(
        "stress-exporter", source_id=1, restart_id="stress-boot",
        event_id="restart", sequence=0, sys_uptime=0,
    )

    for index in range(late_count):
        raw, byte_total, source_port = new_record(index)
        expected_new_bytes += byte_total
        if source_port == 443:
            expected_port_443 += 1
        else:
            expected_port_8443 += 1
        processor.add_data(
            "stress-exporter", 1, 256, record=raw, record_id="late-{:06d}".format(index),
            event_id="late-data-{:06d}".format(index), sequence=1 + index, sys_uptime=1000 + index,
        )

    recovery_started = time.perf_counter()
    template_sys_uptime = 1000 + new_count + 100
    processor.add_template(
        "stress-exporter", 1, 256, NEW_FIELDS,
        event_id="new-template-conflict", sequence=late_count + 1, sys_uptime=template_sys_uptime,
    )
    recovery_seconds = time.perf_counter() - recovery_started

    for offset in range(after_count):
        index = late_count + offset
        raw, byte_total, source_port = new_record(index)
        expected_new_bytes += byte_total
        if source_port == 443:
            expected_port_443 += 1
        else:
            expected_port_8443 += 1
        sequence = 1 if offset == 0 else 1000 + offset
        processor.add_data(
            "stress-exporter", 1, 256, record=raw, record_id="after-{:06d}".format(offset),
            event_id="after-data-{:06d}".format(offset), sequence=sequence,
            sys_uptime=template_sys_uptime + 1 + offset,
        )

    processor.add_data(
        "stress-exporter", 1, 256, record=new_record(999_999)[0][:12],
        record_id="truncated-record", event_id="truncated", sequence=1_000_000,
        sys_uptime=template_sys_uptime + after_count + 2,
    )
    processor.add_data(
        "stress-exporter", 1, 999, record=b"\x01\x02\x03",
        record_id="unknown-template-record", event_id="unknown", sequence=1_000_001,
        sys_uptime=template_sys_uptime + after_count + 3,
    )

    report = processor.report()
    elapsed = time.perf_counter() - started
    max_rss_mb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0

    checks = []
    statistics = report["statistics"]
    actual_bytes = next(
        item["total"] for item in statistics["counter_totals"] if item["field_type"] == 1
    )
    expected_bytes = expected_old_bytes + expected_new_bytes
    checks.append(("byte_total", actual_bytes == expected_bytes, actual_bytes, expected_bytes))
    checks.append((
        "dst_port_8080_count",
        statistics["field_histograms"]["L4_DST_PORT"].get("8080") == new_count,
        statistics["field_histograms"]["L4_DST_PORT"].get("8080"),
        new_count,
    ))
    checks.append((
        "src_port_443_count",
        statistics["field_histograms"]["L4_SRC_PORT"].get("443") == expected_port_443,
        statistics["field_histograms"]["L4_SRC_PORT"].get("443"),
        expected_port_443,
    ))
    checks.append((
        "src_port_8443_count",
        statistics["field_histograms"]["L4_SRC_PORT"].get("8443") == expected_port_8443,
        statistics["field_histograms"]["L4_SRC_PORT"].get("8443"),
        expected_port_8443,
    ))
    checks.append((
        "summary_counts",
        report["summary"]["records_total"] == old_count + new_count + 2
        and report["summary"]["records_parsed"] == old_count + new_count
        and report["summary"]["records_unparsable"] == 2,
        report["summary"],
        {"total": old_count + new_count + 2, "parsed": old_count + new_count, "unparsable": 2},
    ))
    unattributed = {item["record_id"] for item in report["unattributed_records"]}
    checks.append((
        "unattributed_marking",
        unattributed == {"truncated-record", "unknown-template-record"},
        sorted(unattributed),
        ["truncated-record", "unknown-template-record"],
    ))
    sequence_kinds = {event["kind"] for event in report["sequence_events"]}
    checks.append((
        "combined_lifecycle_events",
        {"RESTART_DETECTED", "TEMPLATE_OVERWRITTEN", "LATE_TEMPLATE_RECOVERY"} <= {
            step["code"] for step in report["recovery_order"]
        }
        and "sequence_rollback" in sequence_kinds
        and "restart_sequence_reset" in sequence_kinds,
        sorted(sequence_kinds),
        ["restart_sequence_reset", "sequence_rollback"],
    ))

    failed = [check for check in checks if not check[1]]
    if args.max_rss_mb is not None and max_rss_mb > args.max_rss_mb:
        failed.append(("max_rss_mb", False, round(max_rss_mb, 1), args.max_rss_mb))
    if args.max_seconds is not None and elapsed > args.max_seconds:
        failed.append(("elapsed_seconds", False, round(elapsed, 3), args.max_seconds))
    if args.max_recovery_seconds is not None and recovery_seconds > args.max_recovery_seconds:
        failed.append(("recovery_seconds", False, round(recovery_seconds, 3), args.max_recovery_seconds))

    result = {
        "ok": not failed,
        "profile": args.profile,
        "records": old_count + new_count + 2,
        "new_records": new_count,
        "late_records": late_count,
        "elapsed_seconds": round(elapsed, 3),
        "recovery_seconds": round(recovery_seconds, 3),
        "max_rss_mb": round(max_rss_mb, 1),
        "summary": report["summary"],
        "checks": [
            {"name": name, "passed": passed, "actual": actual, "expected": expected}
            for name, passed, actual, expected in checks
        ],
        "thresholds": {
            "max_rss_mb": args.max_rss_mb,
            "max_seconds": args.max_seconds,
            "max_recovery_seconds": args.max_recovery_seconds,
        },
    }
    rendered = json.dumps(result, ensure_ascii=False, indent=2, sort_keys=False)
    print(rendered)
    if args.output:
        Path(args.output).write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 1 if failed else 0


def build_parser():
    parser = argparse.ArgumentParser(description="Run the combined NetFlow v9 lifecycle stress validation.")
    parser.add_argument("--records", type=int, default=20_000, help="Valid post-restart records")
    parser.add_argument("--old-records", type=int, default=1_000, help="Valid pre-restart records")
    parser.add_argument("--late-records", type=int, default=None, help="Records buffered before the new template")
    parser.add_argument("--profile", choices=("aggregate", "full"), default="aggregate")
    parser.add_argument("--sample-limit", type=int, default=100)
    parser.add_argument("--diagnostic-sample-limit", type=int, default=100)
    parser.add_argument("--max-rss-mb", type=float, default=256.0)
    parser.add_argument("--max-seconds", type=float, default=30.0)
    parser.add_argument("--max-recovery-seconds", type=float, default=10.0)
    parser.add_argument("--output", help="Write the full bounded report JSON to this path")
    return parser


if __name__ == "__main__":
    raise SystemExit(run_validation(build_parser().parse_args()))
