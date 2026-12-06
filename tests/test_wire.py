import unittest

from netflow_v9.state_machine import LifecycleProcessor
from netflow_v9.wire import (
    WireError,
    build_data_flowset,
    build_datagram,
    build_template_flowset,
    parse_datagram,
)

OLD_FIELDS = [
    {"type": 1, "length": 4},
    {"type": 8, "length": 4},
    {"type": 11, "length": 2},
    {"type": 7, "length": 2},
    {"type": 12, "length": 4},
]
OLD_RECORD = "0000022b0a00000a005030390a000014"


class WireParserTests(unittest.TestCase):
    def test_template_and_data_in_same_datagram_apply_template_first(self):
        template_flowset = build_template_flowset(256, OLD_FIELDS)
        data_flowset = build_data_flowset(256, [bytes.fromhex(OLD_RECORD)])
        packet = build_datagram(
            [template_flowset, data_flowset],
            sequence=101,
            source_id=7,
            sys_uptime=121000,
        )

        datagram = parse_datagram(packet)
        self.assertEqual(datagram.version, 9)
        self.assertEqual(datagram.sequence, 101)
        self.assertEqual(datagram.source_id, 7)
        self.assertEqual(datagram.sys_uptime, 121000)
        self.assertEqual([fs.flow_set_id for fs in datagram.flowsets], [0, 256])
        self.assertEqual(datagram.flowsets[0].templates[0].template_id, 256)
        self.assertEqual(
            [spec.type for spec in datagram.flowsets[0].templates[0].fields],
            [1, 8, 11, 7, 12],
        )

        processor = LifecycleProcessor()
        processor.process_datagram(packet, exporter="198.51.100.10")
        report = processor.report()

        self.assertEqual(report["summary"]["records_parsed"], 1)
        record = report["records"][0]
        self.assertEqual(record["source_id"], 7)
        self.assertEqual(record["values"]["IN_BYTES"], 555)
        self.assertEqual(record["values"]["L4_DST_PORT"], 80)
        self.assertEqual(record["values"]["L4_SRC_PORT"], 12345)
        self.assertEqual(record["usable_template"]["version"], 1)

    def test_options_template_wire_layout_uses_scope_then_options(self):
        options_template = build_template_flowset(
            257,
            [
                {"type": 34, "name": "SAMPLING_INTERVAL", "length": 4},
                {"type": 35, "name": "SAMPLING_ALGORITHM", "length": 1},
            ],
            kind="options_template",
            scope_fields=[{"type": 2, "name": "INTERFACE", "length": 2}],
        )
        options_data = build_data_flowset(257, [bytes.fromhex("00070000006402")])
        packet = build_datagram([options_template, options_data], source_id=3, sequence=8)

        datagram = parse_datagram(packet)
        template = datagram.flowsets[0].templates[0]
        self.assertEqual(template.kind, "options_template")
        self.assertEqual([spec.name for spec in template.scope_fields], ["INTERFACE"])
        self.assertEqual([spec.name for spec in template.fields], ["SAMPLING_INTERVAL", "SAMPLING_ALGORITHM"])

        processor = LifecycleProcessor()
        processor.process_datagram(packet, exporter="10.0.0.9")
        record = processor.report()["records"][0]
        self.assertEqual(record["values"]["INTERFACE"], 7)
        self.assertEqual(record["values"]["SAMPLING_INTERVAL"], 100)
        self.assertEqual(record["values"]["SAMPLING_ALGORITHM"], 2)

    def test_data_flowset_before_template_in_same_datagram_is_replayed(self):
        data_flowset = build_data_flowset(256, [bytes.fromhex(OLD_RECORD)])
        template_flowset = build_template_flowset(256, OLD_FIELDS)
        packet = build_datagram([data_flowset, template_flowset], sequence=12)

        processor = LifecycleProcessor()
        processor.process_datagram(packet, exporter="10.0.0.1")
        report = processor.report()

        self.assertEqual(report["summary"]["records_total"], 1)
        record = report["records"][0]
        self.assertEqual(record["status"], "parsed")
        self.assertEqual(record["resolution"], "late_template_payload")
        self.assertEqual(record["values"]["L4_DST_PORT"], 80)
        self.assertIn("LATE_TEMPLATE_RECOVERY", [step["code"] for step in report["recovery_order"]])

    def test_rejects_short_or_wrong_version_datagram(self):
        with self.assertRaises(WireError):
            parse_datagram(b"\x00\x09")
        bad_version = build_datagram([], version=10)
        with self.assertRaises(WireError):
            parse_datagram(bad_version)


if __name__ == "__main__":
    unittest.main()
