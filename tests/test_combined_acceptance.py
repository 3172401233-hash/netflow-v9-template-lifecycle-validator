import json
import socket
import struct
import unittest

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
    old_bytes = 1000 + index
    return (
        struct.pack(">I", old_bytes)
        + socket.inet_aton("10.0.0.{}".format(1 + index))
        + struct.pack(">HH", 80, 12345)
        + socket.inet_aton("10.0.0.2")
    ), old_bytes


def new_record(index):
    byte_total = 10_000_000 + index
    source_port = 443 if index % 2 == 0 else 8443
    return (
        byte_total.to_bytes(8, "big")
        + b"\x06"
        + socket.inet_aton("192.168.0.{}".format(1 + index % 254))
        + socket.inet_aton("192.168.1.2")
        + struct.pack(">HH", source_port, 8080)
    ), byte_total, source_port


def drive_combined(processor, old_count=20, late_count=40, after_count=60):
    expected = {
        "old_byte_total": 0,
        "new_byte_total": 0,
        "old_count": old_count,
        "new_count": late_count + after_count,
        "port_443": 0,
        "port_8443": 0,
    }
    processor.add_template(
        "acceptance", 1, 256, OLD_FIELDS,
        event_id="old-template", sequence=100, sys_uptime=1000,
    )
    for index in range(old_count):
        raw, byte_total = old_record(index)
        expected["old_byte_total"] += byte_total
        processor.add_data(
            "acceptance", 1, 256, record=raw, record_id="old-{:03d}".format(index),
            event_id="old-data-{}".format(index), sequence=101 + index, sys_uptime=1001 + index,
        )

    processor.restart(
        "acceptance", source_id=1, restart_id="boot-combined",
        event_id="restart", sequence=0, sys_uptime=0,
    )

    for index in range(late_count):
        raw, byte_total, source_port = new_record(index)
        expected["new_byte_total"] += byte_total
        expected["port_443" if source_port == 443 else "port_8443"] += 1
        processor.add_data(
            "acceptance", 1, 256, record=raw, record_id="late-{:03d}".format(index),
            event_id="late-data-{}".format(index), sequence=1 + index, sys_uptime=1000 + index,
        )

    processor.add_template(
        "acceptance", 1, 256, NEW_FIELDS,
        event_id="new-template-conflict", sequence=late_count + 1, sys_uptime=1100,
    )

    for offset in range(after_count):
        index = late_count + offset
        raw, byte_total, source_port = new_record(index)
        expected["new_byte_total"] += byte_total
        expected["port_443" if source_port == 443 else "port_8443"] += 1
        sequence = 1 if offset == 0 else 1000 + offset
        processor.add_data(
            "acceptance", 1, 256, record=raw, record_id="after-{:03d}".format(offset),
            event_id="after-data-{}".format(offset), sequence=sequence, sys_uptime=1200 + offset,
        )

    truncated_raw = new_record(999)[0][:12]
    processor.add_data(
        "acceptance", 1, 256, record=truncated_raw, record_id="truncated-record",
        event_id="truncated-data", sequence=2000, sys_uptime=2000,
    )
    processor.add_data(
        "acceptance", 1, 999, record=b"\x01\x02\x03", record_id="unknown-template-record",
        event_id="unknown-data", sequence=2001, sys_uptime=2001,
    )
    expected["total_records"] = old_count + late_count + after_count + 2
    expected["parsed_records"] = old_count + late_count + after_count
    expected["unparsable_records"] = 2
    return expected


class CombinedAcceptanceTests(unittest.TestCase):
    def assert_statistics_match(self, report, expected):
        statistics = report["statistics"]
        counter_total = next(
            item["total"] for item in statistics["counter_totals"] if item["field_type"] == 1
        )
        self.assertEqual(counter_total, expected["old_byte_total"] + expected["new_byte_total"])

        dst_ports = statistics["field_histograms"]["L4_DST_PORT"]
        self.assertEqual(dst_ports["80"], expected["old_count"])
        self.assertEqual(dst_ports["8080"], expected["new_count"])
        src_ports = statistics["field_histograms"]["L4_SRC_PORT"]
        self.assertEqual(src_ports["12345"], expected["old_count"])
        self.assertEqual(src_ports["443"], expected["port_443"])
        self.assertEqual(src_ports["8443"], expected["port_8443"])
        self.assertEqual(statistics["field_histograms"]["PROTOCOL"]["6"], expected["new_count"])

        pairs = {
            (pair["protocol"], pair["source_port"], pair["destination_port"]): pair
            for pair in statistics["port_pair_statistics"]
        }
        old_pair = pairs[(None, 12345, 80)]
        self.assertEqual(old_pair["record_count"], expected["old_count"])
        self.assertEqual(old_pair["in_bytes"], expected["old_byte_total"])
        self.assertEqual(pairs[(6, 443, 8080)]["record_count"], expected["port_443"])
        self.assertEqual(pairs[(6, 8443, 8080)]["record_count"], expected["port_8443"])

        attribution = {
            (item["boot_epoch"], item["template_id"], item["template_version"]): item
            for item in statistics["template_attribution"]
        }
        self.assertEqual(attribution[(0, 256, 1)]["parsed_count"], expected["old_count"])
        self.assertEqual(attribution[(1, 256, 2)]["parsed_count"], expected["new_count"])
        self.assertEqual(attribution[(1, 256, 2)]["unparsable_count"], 1)
        self.assertEqual(attribution[(1, 999, None)]["unparsable_count"], 1)

    def test_combined_conflict_rollback_and_restart_full_audit(self):
        processor = LifecycleProcessor()
        expected = drive_combined(processor)
        report = processor.report()

        self.assertEqual(report["summary"]["records_total"], expected["total_records"])
        self.assertEqual(report["summary"]["records_parsed"], expected["parsed_records"])
        self.assertEqual(report["summary"]["records_unparsable"], expected["unparsable_records"])
        self.assertEqual(report["summary"]["records_unattributed"], 2)
        self.assertAlmostEqual(
            report["summary"]["attribution_rate"],
            expected["parsed_records"] / expected["total_records"],
            places=6,
        )

        stream = report["stream_states"]["acceptance|1"]
        self.assertEqual(stream["boot_epoch"], 1)
        self.assertEqual(stream["restart_count"], 1)
        self.assertEqual(stream["sequence_rollbacks"], 1)
        sequence_kinds = [event["kind"] for event in report["sequence_events"]]
        self.assertIn("restart_sequence_reset", sequence_kinds)
        self.assertIn("sequence_rollback", sequence_kinds)
        rollback = next(event for event in report["sequence_events"] if event["kind"] == "sequence_rollback")
        self.assertEqual((rollback["previous_sequence"], rollback["sequence"]), (41, 1))

        overwrite = next(
            finding for finding in report["wrong_templates"]
            if finding["code"] == "TEMPLATE_LAYOUT_OVERWRITTEN"
        )
        self.assertTrue(overwrite["reused_template_id_across_restart"])
        stale_findings = [
            finding for finding in report["wrong_templates"]
            if finding["code"] == "STALE_TEMPLATE_AFTER_RESTART"
        ]
        self.assertEqual(len(stale_findings), 40)
        self.assertTrue(all(item["status"] == "corrected_by_late_template" for item in stale_findings))

        unattributed_ids = {record["record_id"] for record in report["unattributed_records"]}
        self.assertEqual(unattributed_ids, {"truncated-record", "unknown-template-record"})
        self.assertTrue(all(record["attribution"] == "unattributed" for record in report["unattributed_records"]))

        late_record = next(record for record in report["records"] if record["record_id"] == "late-039")
        self.assertEqual(late_record["status"], "parsed")
        self.assertEqual(late_record["resolution"], "late_template")
        self.assertEqual(late_record["values"]["L4_DST_PORT"], 8080)
        self.assertEqual(late_record["values"]["L4_SRC_PORT"], 8443)

        codes = [step["code"] for step in report["recovery_order"]]
        self.assertLess(codes.index("RESTART_DETECTED"), codes.index("STALE_TEMPLATE_BLOCKED"))
        self.assertLess(codes.index("STALE_TEMPLATE_BLOCKED"), codes.index("TEMPLATE_OVERWRITTEN"))
        self.assertLess(codes.index("TEMPLATE_OVERWRITTEN"), codes.index("LATE_TEMPLATE_RECOVERY"))
        self.assert_statistics_match(report, expected)

    def test_combined_scenario_throughput_mode_preserves_accuracy(self):
        processor = LifecycleProcessor(record_mode="aggregate", sample_limit=5)
        expected = drive_combined(processor)
        report = processor.report()

        self.assertEqual(report["record_retention"]["mode"], "aggregate")
        self.assertEqual(report["record_retention"]["retained_record_details"], 7)
        self.assertEqual(report["summary"]["records_total"], expected["total_records"])
        self.assertEqual(report["summary"]["records_parsed"], expected["parsed_records"])
        self.assertEqual(report["summary"]["records_unparsable"], expected["unparsable_records"])
        unattributed_ids = {record["record_id"] for record in report["unattributed_records"]}
        self.assertEqual(unattributed_ids, {"truncated-record", "unknown-template-record"})
        self.assert_statistics_match(report, expected)


    def test_same_restart_identifier_is_isolated_by_exporter(self):
        processor = LifecycleProcessor()
        raw_old, _ = old_record(0)
        for exporter in ("exporter-a", "exporter-b"):
            processor.add_template(exporter, 1, 256, OLD_FIELDS, event_id="{}-template".format(exporter))
            processor.add_data(
                exporter, 1, 256, record=raw_old, record_id="{}-old".format(exporter),
                event_id="{}-old-data".format(exporter),
            )
            processor.restart(
                exporter, source_id=1, restart_id="shared-boot-id",
                event_id="{}-restart".format(exporter), sequence=0, sys_uptime=0,
            )

        report = processor.report()
        self.assertEqual(report["stream_states"]["exporter-a|1"]["restart_count"], 1)
        self.assertEqual(report["stream_states"]["exporter-b|1"]["restart_count"], 1)
        self.assertNotIn(("exporter-a", 1, 256), processor.active_templates)
        self.assertNotIn(("exporter-b", 1, 256), processor.active_templates)


if __name__ == "__main__":
    unittest.main()
