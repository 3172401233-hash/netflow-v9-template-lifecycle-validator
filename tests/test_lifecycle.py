import unittest

from netflow_v9.state_machine import LifecycleError, LifecycleProcessor, process_events


OLD_FIELDS = [
    {"type": 1, "name": "IN_BYTES", "length": 4},
    {"type": 8, "name": "IPV4_SRC_ADDR", "length": 4},
    {"type": 11, "name": "L4_DST_PORT", "length": 2},
    {"type": 7, "name": "L4_SRC_PORT", "length": 2},
    {"type": 12, "name": "IPV4_DST_ADDR", "length": 4},
]

NEW_FIELDS = [
    {"type": 1, "name": "IN_BYTES", "length": 8},
    {"type": 8, "name": "IPV4_SRC_ADDR", "length": 4},
    {"type": 12, "name": "IPV4_DST_ADDR", "length": 4},
    {"type": 7, "name": "L4_SRC_PORT", "length": 2},
    {"type": 11, "name": "L4_DST_PORT", "length": 2},
]

OLD_RECORD = "0000022b0a00000a005030390a000014"
# New layout: 64-bit bytes, IPv4 src/dst, source port 443, destination port 8080.
NEW_RECORD = "000462d53c8abac0c0a80101c0a8010201bb1f90"


def by_record_id(report, record_id):
    return next(record for record in report["records"] if record["record_id"] == record_id)


def recovery_codes(report):
    return [step["code"] for step in report["recovery_order"]]


class LateTemplateAndRestartTests(unittest.TestCase):
    def test_restart_blocks_old_template_then_late_new_template_recovers_record(self):
        processor = LifecycleProcessor()
        processor.add_template(
            "198.51.100.10", 1, 256, OLD_FIELDS,
            event_id="old-template", sequence=100, sys_uptime=120000,
        )
        processor.add_data(
            "198.51.100.10", 1, 256, record=OLD_RECORD, record_id="old-flow",
            event_id="old-data", sequence=101, sys_uptime=121000,
        )
        processor.restart(
            "198.51.100.10", source_id=1, restart_id="boot-2",
            event_id="restart", sequence=0, sys_uptime=0,
        )
        late_result = processor.add_data(
            "198.51.100.10", 1, 256, record=NEW_RECORD, record_id="late-new-flow",
            event_id="late-data", sequence=1, sys_uptime=1000,
        )[0]

        self.assertEqual(late_result.status, "pending")
        self.assertEqual(len(processor.wrong_templates), 1)
        stale_finding = processor.wrong_templates[0]
        self.assertEqual(stale_finding["code"], "STALE_TEMPLATE_AFTER_RESTART")
        self.assertEqual(stale_finding["legacy_values"]["L4_DST_PORT"], 49320)
        self.assertEqual(stale_finding["legacy_values"]["L4_SRC_PORT"], 257)
        self.assertEqual(stale_finding["legacy_values"]["IN_BYTES"], 287445)

        processor.add_template(
            "198.51.100.10", 1, 256, NEW_FIELDS,
            event_id="new-template", sequence=2, sys_uptime=1100,
        )
        report = processor.report()
        late_record = by_record_id(report, "late-new-flow")

        self.assertEqual(late_record["status"], "parsed")
        self.assertEqual(late_record["parse_status"], "complete")
        self.assertEqual(late_record["resolution"], "late_template")
        self.assertEqual(late_record["resolved_event_id"], "new-template")
        self.assertEqual(late_record["usable_template"]["version"], 2)
        self.assertEqual(late_record["usable_template"]["epoch"], 1)
        self.assertEqual(late_record["values"]["IN_BYTES"], 1_234_567_890_123_456)
        self.assertEqual(late_record["values"]["IPV4_SRC_ADDR"], "192.168.1.1")
        self.assertEqual(late_record["values"]["IPV4_DST_ADDR"], "192.168.1.2")
        self.assertEqual(late_record["values"]["L4_SRC_PORT"], 443)
        self.assertEqual(late_record["values"]["L4_DST_PORT"], 8080)

        stale_finding = next(
            finding for finding in report["wrong_templates"]
            if finding["kind"] == "stale_record_misparse_risk"
        )
        self.assertEqual(stale_finding["status"], "corrected_by_late_template")
        self.assertEqual(stale_finding["corrected_values"]["L4_DST_PORT"], 8080)
        self.assertEqual(stale_finding["corrected_values"]["IN_BYTES"], 1_234_567_890_123_456)

        overwrite = next(
            finding for finding in report["wrong_templates"]
            if finding["kind"] == "template_overwrite"
        )
        self.assertEqual(overwrite["code"], "TEMPLATE_LAYOUT_OVERWRITTEN")
        self.assertTrue(overwrite["reused_template_id_across_restart"])
        changed_types = [
            change["new"]["name"] for change in overwrite["layout_changes"]["changed_fields"]
        ]
        self.assertIn("IPV4_DST_ADDR", changed_types)
        self.assertIn("L4_DST_PORT", changed_types)

        codes = recovery_codes(report)
        for expected in (
            "RESTART_DETECTED",
            "STALE_TEMPLATE_BLOCKED",
            "TEMPLATE_OVERWRITTEN",
            "LATE_TEMPLATE_RECOVERY",
        ):
            self.assertIn(expected, codes)
        self.assertLess(codes.index("RESTART_DETECTED"), codes.index("STALE_TEMPLATE_BLOCKED"))
        self.assertLess(codes.index("STALE_TEMPLATE_BLOCKED"), codes.index("TEMPLATE_OVERWRITTEN"))
        self.assertLess(codes.index("TEMPLATE_OVERWRITTEN"), codes.index("LATE_TEMPLATE_RECOVERY"))

        key = "198.51.100.10|1|256"
        history = report["templates"][key]["history"]
        self.assertEqual([template["version"] for template in history], [1, 2])
        self.assertEqual(history[0]["status"], "quarantined")
        self.assertEqual(history[1]["status"], "active")
        self.assertEqual(report["summary"]["records_unparsable"], 0)


class CacheKeyAndOverwriteTests(unittest.TestCase):
    def test_template_ids_are_isolated_by_exporter_and_source_id(self):
        processor = LifecycleProcessor()
        processor.add_template("exporter-a", 1, 256, OLD_FIELDS, event_id="a1")
        processor.add_template("exporter-a", 2, 256, NEW_FIELDS, event_id="a2")
        processor.add_template("exporter-b", 1, 256, NEW_FIELDS, event_id="b1")

        processor.add_data("exporter-a", 1, 256, record=OLD_RECORD, record_id="a1-record")
        processor.add_data("exporter-a", 2, 256, record=NEW_RECORD, record_id="a2-record")
        processor.add_data("exporter-b", 1, 256, record=NEW_RECORD, record_id="b1-record")
        report = processor.report()

        self.assertEqual(by_record_id(report, "a1-record")["values"]["L4_DST_PORT"], 80)
        self.assertEqual(by_record_id(report, "a2-record")["values"]["L4_DST_PORT"], 8080)
        self.assertEqual(by_record_id(report, "b1-record")["values"]["L4_DST_PORT"], 8080)
        self.assertIn("exporter-a|1|256", report["templates"])
        self.assertIn("exporter-a|2|256", report["templates"])
        self.assertIn("exporter-b|1|256", report["templates"])
        self.assertEqual(len(report["templates"]["exporter-a|1|256"]["history"]), 1)

    def test_same_boot_template_overwrite_keeps_old_result_snapshot(self):
        processor = LifecycleProcessor()
        processor.add_template("r", 1, 256, OLD_FIELDS, event_id="old-t", sequence=1)
        processor.add_data("r", 1, 256, record=OLD_RECORD, record_id="old-record", sequence=2)
        processor.add_template("r", 1, 256, NEW_FIELDS, event_id="new-t", sequence=3)
        processor.add_data("r", 1, 256, record=NEW_RECORD, record_id="new-record", sequence=4)
        report = processor.report()

        old_record = by_record_id(report, "old-record")
        new_record = by_record_id(report, "new-record")
        self.assertEqual(old_record["usable_template"]["version"], 1)
        self.assertEqual(old_record["values"]["L4_DST_PORT"], 80)
        self.assertEqual(new_record["usable_template"]["version"], 2)
        self.assertEqual(new_record["values"]["L4_DST_PORT"], 8080)
        self.assertTrue(
            any(w["code"] == "TEMPLATE_LAYOUT_OVERWRITTEN" for w in report["wrong_templates"])
        )


class SequenceTests(unittest.TestCase):
    def test_unexpected_sequence_rollback_is_recorded_but_records_still_parse(self):
        processor = LifecycleProcessor()
        processor.add_template("r", 1, 256, NEW_FIELDS, event_id="t", sequence=1, sys_uptime=100)
        processor.add_data("r", 1, 256, record=NEW_RECORD, record_id="a", sequence=2, sys_uptime=101)
        processor.add_data("r", 1, 256, record=NEW_RECORD, record_id="b", sequence=4, sys_uptime=102)
        processor.add_data("r", 1, 256, record=NEW_RECORD, record_id="c", sequence=3, sys_uptime=103)
        report = processor.report()

        self.assertEqual(report["summary"]["records_parsed"], 3)
        self.assertEqual(len(report["sequence_events"]), 1)
        self.assertEqual(report["sequence_events"][0]["kind"], "sequence_rollback")
        self.assertEqual(report["sequence_events"][0]["previous_sequence"], 4)
        self.assertEqual(report["sequence_events"][0]["sequence"], 3)
        self.assertEqual(processor.streams[("r", 1)].sequence_rollbacks, 1)
        self.assertIn("SEQUENCE_ROLLBACK", recovery_codes(report))

    def test_restart_sequence_reset_does_not_look_like_rollback(self):
        processor = LifecycleProcessor()
        processor.add_template("r", 1, 256, OLD_FIELDS, event_id="old-t", sequence=100, sys_uptime=1000)
        processor.restart("r", source_id=1, restart_id="boot-2", sequence=0, sys_uptime=0)
        processor.add_template("r", 1, 256, NEW_FIELDS, event_id="new-t", sequence=1, sys_uptime=10)
        report = processor.report()

        self.assertEqual(processor.streams[("r", 1)].sequence_rollbacks, 0)
        self.assertEqual([event["kind"] for event in report["sequence_events"]], ["restart_sequence_reset"])
        self.assertEqual(report["summary"]["records_unparsable"], 0)


class MissingFieldAndFinalizationTests(unittest.TestCase):
    def test_truncated_record_is_unparsable_with_partial_fields(self):
        report = process_events(
            [
                {"type": "template", "exporter": "r", "source_id": 1, "template_id": 256, "fields": NEW_FIELDS},
                {
                    "type": "data",
                    "exporter": "r",
                    "source_id": 1,
                    "template_id": 256,
                    "record_id": "short",
                    "record": bytes.fromhex(NEW_RECORD)[:10].hex(),
                },
            ]
        )
        record = by_record_id(report, "short")
        self.assertEqual(record["status"], "unparsable")
        self.assertEqual(record["parse_status"], "truncated")
        self.assertEqual([field["name"] for field in record["fields"]], ["IN_BYTES"])
        self.assertEqual(
            [field["name"] for field in record["missing_fields"]],
            ["IPV4_SRC_ADDR", "IPV4_DST_ADDR", "L4_SRC_PORT", "L4_DST_PORT"],
        )
        self.assertIn("short", [item["record_id"] for item in report["unparsable_records"]])

    def test_missing_template_at_end_is_unparsable_and_recovery_incomplete(self):
        report = process_events(
            [
                {
                    "type": "data",
                    "exporter": "r",
                    "source_id": 1,
                    "template_id": 999,
                    "record_id": "no-template",
                    "record": "010203040506",
                }
            ]
        )
        record = by_record_id(report, "no-template")
        self.assertEqual(record["status"], "unparsable")
        self.assertEqual(record["parse_status"], "template_missing")
        self.assertIsNone(record["usable_template"])
        codes = recovery_codes(report)
        self.assertIn("RECORD_BUFFERED", codes)
        self.assertIn("RECOVERY_INCOMPLETE", codes)

    def test_pending_record_before_restart_is_not_resolved_by_future_template(self):
        processor = LifecycleProcessor()
        processor.add_data(
            "r", 1, 256, record=NEW_RECORD, record_id="before-restart",
            event_id="early-data", sequence=1, sys_uptime=10,
        )
        processor.restart("r", source_id=1, restart_id="boot-2", sequence=0, sys_uptime=0)
        processor.add_template("r", 1, 256, NEW_FIELDS, event_id="new-template", sequence=1, sys_uptime=20)
        report = processor.report()

        record = by_record_id(report, "before-restart")
        self.assertEqual(record["status"], "unparsable")
        self.assertEqual(record["parse_status"], "superseded_by_restart")
        self.assertIsNone(record["usable_template"])

    def test_invalid_event_is_collected_not_raised_in_batch_mode(self):
        report = process_events(
            [{"type": "data", "exporter": "r", "source_id": 1, "template_id": 256}]
        )
        self.assertEqual(report["summary"]["event_errors"], 1)
        self.assertIn("no record bytes", report["event_errors"][0]["error"])

        with self.assertRaises(LifecycleError):
            process_events(
                [{"type": "data", "exporter": "r", "source_id": 1, "template_id": 256}],
                strict=True,
            )


if __name__ == "__main__":
    unittest.main()
