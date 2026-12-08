import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "stress_validation.py"


class StressToolTests(unittest.TestCase):
    def test_small_combined_stress_passes_all_checks(self):
        result = subprocess.run(
            [
                sys.executable,
                str(TOOL),
                "--records",
                "100",
                "--old-records",
                "20",
                "--late-records",
                "60",
                "--profile",
                "aggregate",
                "--sample-limit",
                "5",
                "--diagnostic-sample-limit",
                "5",
                "--max-rss-mb",
                "512",
                "--max-seconds",
                "10",
                "--max-recovery-seconds",
                "5",
            ],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, msg=result.stderr + result.stdout)
        report = json.loads(result.stdout)
        self.assertTrue(report["ok"])
        self.assertEqual(report["summary"]["records_total"], 122)
        self.assertEqual(report["summary"]["records_parsed"], 120)
        self.assertEqual(report["summary"]["records_unparsable"], 2)
        self.assertTrue(all(check["passed"] for check in report["checks"]))

    def test_medium_combined_stress_enforces_accuracy_and_budgets(self):
        result = subprocess.run(
            [
                sys.executable,
                str(TOOL),
                "--records",
                "20000",
                "--old-records",
                "1000",
                "--late-records",
                "10000",
                "--profile",
                "aggregate",
                "--sample-limit",
                "20",
                "--diagnostic-sample-limit",
                "20",
                "--max-rss-mb",
                "256",
                "--max-seconds",
                "30",
                "--max-recovery-seconds",
                "10",
            ],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, msg=result.stderr + result.stdout)
        report = json.loads(result.stdout)
        self.assertTrue(report["ok"])
        self.assertEqual(report["summary"]["records_total"], 21002)
        self.assertEqual(report["summary"]["records_parsed"], 21000)
        self.assertEqual(report["summary"]["records_unparsable"], 2)
        self.assertLessEqual(report["max_rss_mb"], 256.0)
        self.assertLessEqual(report["elapsed_seconds"], 30.0)
        self.assertLessEqual(report["recovery_seconds"], 10.0)
        self.assertTrue(all(check["passed"] for check in report["checks"]))


if __name__ == "__main__":
    unittest.main()
