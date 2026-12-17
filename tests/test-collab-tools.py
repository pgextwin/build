#!/usr/bin/env python3
"""CI wiring tests for tools/collab M1-M6 operational tooling."""

import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COLLAB_DIR = ROOT / "tools" / "collab"

COLLAB_SCRIPTS = (
    "m1_m2_turn_ledger_validator.py",
    "m3_ci_full_aggregator.py",
    "m4_m5_handoff_stall_replay.py",
    "m6_board_sync_diff_guard.py",
)


class CollabM1M6WiringTests(unittest.TestCase):
    def test_all_collab_scripts_exist_and_pass_self_test(self):
        for name in COLLAB_SCRIPTS:
            script = COLLAB_DIR / name
            with self.subTest(script=name):
                self.assertTrue(script.is_file(), f"Missing {script}")
                res = subprocess.run(
                    [sys.executable, str(script), "--self-test"],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(
                    res.returncode,
                    0,
                    f"{name} --self-test failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}",
                )

    def test_validate_workflow_wires_collab_tests(self):
        wf = (ROOT / ".github" / "workflows" / "validate.yml").read_text(encoding="utf-8")
        self.assertIn("tests/test-collab-tools.py", wf)


if __name__ == "__main__":
    unittest.main()
