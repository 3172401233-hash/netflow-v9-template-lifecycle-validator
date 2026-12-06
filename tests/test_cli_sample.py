import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "samples" / "events.json"


class CliSampleTests(unittest.TestCase):
    def test_sample_replay_writes_corrected_report(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            output = Path(temp_dir) / "report.json"
            command = [
                sys.executable,
                "-m",
                "netflow_v9.cli",
                str(SAMPLE),
                "--output",
                str(output),
            ]
            result = subprocess.run(
                command,
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, msg=result.stderr)
            self.assertTrue(output.exists())

            report = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(report["summary"]["events_processed"], 11)
            self.assertEqual(report["summary"]["records_total"], 7)
            self.assertEqual(report["summary"]["records_parsed"], 5)
            self.assertEqual(report["summary"]["records_unparsable"], 2)

            late = next(
                record for record in report["records"]
                if record["record_id"] == "new-flow-late-001"
            )
            self.assertEqual(late["status"], "parsed")
            self.assertEqual(late["resolution"], "late_template")
            self.assertEqual(late["values"]["IN_BYTES"], 1_234_567_890_123_456)
            self.assertEqual(late["values"]["L4_SRC_PORT"], 443)
            self.assertEqual(late["values"]["L4_DST_PORT"], 8080)

            unparsable_ids = {record["record_id"] for record in report["unparsable_records"]}
            self.assertEqual(
                unparsable_ids,
                {"new-flow-truncated-004", "unknown-template-flow-005"},
            )
            codes = [step["code"] for step in report["recovery_order"]]
            self.assertIn("RESTART_DETECTED", codes)
            self.assertIn("STALE_TEMPLATE_BLOCKED", codes)
            self.assertIn("TEMPLATE_OVERWRITTEN", codes)
            self.assertIn("LATE_TEMPLATE_RECOVERY", codes)

    def test_strict_mode_returns_nonzero_when_unparsable_records_exist(self):
        result = subprocess.run(
            [sys.executable, "-m", "netflow_v9.cli", str(SAMPLE), "--strict"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 3)
        report = json.loads(result.stdout)
        self.assertEqual(report["summary"]["records_unparsable"], 2)


if __name__ == "__main__":
    unittest.main()
