"""Unit tests for the warn-only PostgreSQL update check (network-free)."""

import io
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import check_postgresql_update as check


def report(rows):
    return {"rows": rows}


class WarningLinesTest(unittest.TestCase):
    def test_new_minor_warns_revision_only_does_not(self):
        rows = report([
            {"major": "15", "pinned": "15.20.1", "latest": "15.21-1",
             "status": "new-minor-available"},
            {"major": "18", "pinned": "18.7.1", "latest": "18.7-4",
             "status": "new-edb-revision-available"},
        ])
        lines = check.warning_lines(rows)
        self.assertEqual(len(lines), 1)
        self.assertIn("pinned 15.20.1 -> latest 15.21-1", lines[0])
        infos = check.info_lines(rows)
        self.assertEqual(len(infos), 1)
        self.assertIn("pinned 18.7.1 -> latest 18.7-4", infos[0])

    def test_up_to_date_and_out_of_scope_do_not_warn(self):
        lines = check.warning_lines(report([
            {"major": "16", "pinned": "16.16.1", "latest": "16.16-1",
             "status": "up-to-date"},
            {"major": "14", "pinned": "14.24.0", "latest": "14.25-1",
             "status": "new-minor-available"},
            {"major": "17", "pinned": "17.12.1", "status": "resolve-failed"},
        ]))
        self.assertEqual(lines, [])


class MainTest(unittest.TestCase):
    def run_main(self, diff_fn):
        with tempfile.TemporaryDirectory() as tmp:
            summary = Path(tmp) / "summary.md"
            out = io.StringIO()
            with redirect_stdout(out):
                code = check.main(["--summary", str(summary)], diff_fn=diff_fn)
            text = summary.read_text(encoding="utf-8") if summary.exists() else ""
            return code, out.getvalue(), text

    def test_diff_warns_and_exits_zero(self):
        code, out, summary = self.run_main(lambda: report([
            {"major": "19", "pinned": "19.0.1", "latest": "19.1-1",
             "status": "new-minor-available"},
        ]))
        self.assertEqual(code, 0)
        self.assertIn("::warning title=PostgreSQL update available::", out)
        self.assertIn("pinned 19.0.1 -> latest 19.1-1", summary)

    def test_revision_only_no_warning_summary_info_exits_zero(self):
        code, out, summary = self.run_main(lambda: report([
            {"major": "18", "pinned": "18.7.1", "latest": "18.7-4",
             "status": "new-edb-revision-available"},
        ]))
        self.assertEqual(code, 0)
        self.assertNotIn("::warning", out)
        self.assertIn("pinned 18.7.1 -> latest 18.7-4", summary)
        self.assertIn("information only", summary)

    def test_partial_failure_warns_not_up_to_date(self):
        code, out, summary = self.run_main(lambda: report([{"major": "18", "status": "resolve-failed"}]))
        self.assertEqual(code, 0)
        self.assertIn("::warning", out)
        self.assertNotIn("up to date", out)
        self.assertIn("resolve-failed", summary)

    def test_check_failure_warns_and_exits_zero(self):
        def boom():
            raise RuntimeError("network down")

        code, out, summary = self.run_main(boom)
        self.assertEqual(code, 0)
        self.assertIn("::warning title=PostgreSQL update check failed::", out)
        self.assertIn("network down", summary)


if __name__ == "__main__":
    unittest.main()
