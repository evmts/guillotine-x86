"""Replay the exact line format emitted by scripts/compare.py."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class BenchmarkTable(unittest.TestCase):
    def render(self, lines):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp, "comparison.log")
            log.write_text("\n".join(lines) + "\n")
            return subprocess.run([sys.executable, Path(__file__).with_name("bench_table.py"), log],
                                  text=True, capture_output=True)

    def test_require_complete_paired_parity(self):
        rows = [f"{mode} w{i} 21000 21000 200 100 PASS" for mode in ("warm", "cold") for i in range(45)]
        log = [*rows, "warm median speed ratio 2.0", "cold median speedup over baseline 1.2", "mismatches 0"]
        result = self.render(log)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.count("geomean 2.000×"), 2)
        for kind, bad in {
            "unfinished": rows,
            "duplicate": [rows[0], *log],
            "short suite": [line for line in log if " w0 " not in line],
            "failed": [*rows, "mismatches 1"],
            "mismatch": [rows[0].replace("PASS", "output_hex"), *log[1:]],
            "gas": [rows[0].replace("21000", "21001", 1), *log[1:]],
            "timing": [rows[0].replace(" 100 ", " -1 "), *log[1:]],
        }.items():
            with self.subTest(kind=kind):
                result = self.render(bad)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")
                self.assertNotIn("Traceback", result.stderr)


if __name__ == "__main__":
    unittest.main()
