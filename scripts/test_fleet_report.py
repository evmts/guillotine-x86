"""Render fleet reports in which some engines have no result."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class FleetReport(unittest.TestCase):
    def test_missing_engines(self):
        zig, peer, x86 = ({"median_ns": n} for n in (30, 20, 10))
        workloads = {
            "alone": {"guillotine-x86": x86},
            "peer": {"guillotine-c": peer, "guillotine-x86": x86},
            "full": {"guillotine": zig, "guillotine-c": peer, "guillotine-x86": x86},
        }
        engines = ["guillotine", "guillotine-c", "guillotine-x86"]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "report.json")
            path.write_text(json.dumps({"engines": engines, "modes": {"warm": {"workloads": workloads}}}))
            result = subprocess.run([sys.executable, Path(__file__).with_name("fleet_report.py"), path],
                                    text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = [line.split() for line in result.stdout.splitlines() if " zig " in line]
        self.assertEqual(rows, [
            ["2.000x", "full", "10", "guillotine-c", "zig", "3.000x"],
            ["2.000x", "peer", "10", "guillotine-c", "zig", "n/a"],
        ])


if __name__ == "__main__":
    unittest.main()
