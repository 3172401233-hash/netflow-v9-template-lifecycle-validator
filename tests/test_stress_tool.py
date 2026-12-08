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


if __name__ == "__main__":
    unittest.main()
