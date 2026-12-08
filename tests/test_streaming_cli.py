import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class StreamingCliTests(unittest.TestCase):
    def test_jsonl_throughput_profile_streams_and_aggregates(self):
        fields = [
            {"type": 1, "name": "IN_BYTES", "length": 8},
            {"type": 4, "name": "PROTOCOL", "length": 1},
            {"type": 7, "name": "L4_SRC_PORT", "length": 2},
            {"type": 11, "name": "L4_DST_PORT", "length": 2},
        ]
        events = [
            {
                "type": "template",
                "exporter": "stream-exporter",
                "source_id": 7,
                "template_id": 256,
                "event_id": "template-1",
                "sequence": 1,
                "sys_uptime": 100,
                "fields": fields,
            }
        ]
        for index in range(500):
            record = (
                (1000 + index).to_bytes(8, "big")
                + b"\x06"
                + (40000 + index % 100).to_bytes(2, "big")
                + (8080).to_bytes(2, "big")
            )
            events.append(
                {
                    "type": "data",
                    "exporter": "stream-exporter",
                    "source_id": 7,
                    "template_id": 256,
                    "record_id": "flow-{:04d}".format(index),
                    "record": record.hex(),
                    "sequence": 2 + index,
                    "sys_uptime": 101 + index,
                }
            )

        with tempfile.TemporaryDirectory() as temp_dir:
            input_path = Path(temp_dir) / "events.jsonl"
            output_path = Path(temp_dir) / "report.json"
            input_path.write_text(
                "\n".join(json.dumps(event, ensure_ascii=False) for event in events) + "\n",
                encoding="utf-8",
            )
            result = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "netflow_v9.cli",
                    str(input_path),
                    "--profile",
                    "throughput",
                    "--sample-limit",
                    "3",
                    "--output",
                    str(output_path),
                ],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, msg=result.stderr)
            report = json.loads(output_path.read_text(encoding="utf-8"))

            self.assertEqual(report["summary"]["records_total"], 500)
            self.assertEqual(report["summary"]["records_parsed"], 500)
            self.assertEqual(report["summary"]["records_unparsable"], 0)
            self.assertEqual(report["record_retention"]["mode"], "aggregate")
            self.assertEqual(report["record_retention"]["retained_record_details"], 3)
            self.assertEqual(report["statistics"]["field_histograms"]["L4_DST_PORT"]["8080"], 500)
            expected_bytes = sum(1000 + index for index in range(500))
            total_bytes = next(
                item["total"]
                for item in report["statistics"]["counter_totals"]
                if item["field_type"] == 1
            )
            self.assertEqual(total_bytes, expected_bytes)

    def test_jsonl_audit_profile_retains_every_record(self):
        fields = [
            {"type": 1, "name": "IN_BYTES", "length": 4},
            {"type": 11, "name": "L4_DST_PORT", "length": 2},
        ]
        record = (777).to_bytes(4, "big") + (443).to_bytes(2, "big")
        lines = [
            json.dumps(
                {
                    "type": "template",
                    "exporter": "audit-exporter",
                    "source_id": 1,
                    "template_id": 256,
                    "fields": fields,
                }
            ),
            json.dumps(
                {
                    "type": "data",
                    "exporter": "audit-exporter",
                    "source_id": 1,
                    "template_id": 256,
                    "record_id": "audit-flow",
                    "record": record.hex(),
                }
            ),
        ]
        with tempfile.TemporaryDirectory() as temp_dir:
            input_path = Path(temp_dir) / "events.ndjson"
            output_path = Path(temp_dir) / "report.json"
            input_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            result = subprocess.run(
                [sys.executable, "-m", "netflow_v9.cli", str(input_path), "--output", str(output_path)],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, msg=result.stderr)
            report = json.loads(output_path.read_text(encoding="utf-8"))
            self.assertEqual(report["record_retention"]["mode"], "full")
            self.assertEqual(len(report["records"]), 1)
            self.assertEqual(report["records"][0]["values"]["L4_DST_PORT"], 443)


if __name__ == "__main__":
    unittest.main()
