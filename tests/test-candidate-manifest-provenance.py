#!/usr/bin/env python3
"""Unit tests for candidate manifest Git blob provenance pre-verification (P1-4)."""
from __future__ import annotations

import importlib.util
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "verify_candidate_manifest_provenance",
    ROOT / "scripts/verify-candidate-manifest-provenance.py",
)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class CandidateManifestProvenanceTests(unittest.TestCase):
    def test_timescaledb_pr981_blob_differs_from_head_and_tsl_rejected(self):
        pr981_blob = "125717c6c64a5de2c33c4471e32aae48aeb14c93"
        main_blob = MOD.resolve_manifest_blob(ROOT, "HEAD", "timescaledb")
        tsl_check = MOD.verify_timescaledb_tsl_rejection(ROOT)

        self.assertNotEqual(pr981_blob, main_blob)
        self.assertTrue(tsl_check["verified"], f"TSL rejection check failed: {tsl_check}")

        report = MOD.evaluate_provenance(
            extension="timescaledb",
            pr_blob=pr981_blob,
            merged_blob=pr981_blob,
            main_blob=main_blob,
            intervening_commits=[
                {
                    "sha": "02aa6a94177b3236e425bbe93c53f13dca8a5221",
                    "subject": "feat(foundation): unify multi-host upstream_source.py (#1008)",
                }
            ],
            tsl_check=tsl_check,
        )
        self.assertEqual(report["status"], "BLOB_MISMATCH_HOLD")
        self.assertEqual(report["remediation"], "HOLD_FOR_CANONICAL_RECREATION")
        self.assertTrue(report["prMatchesMerged"])
        self.assertFalse(report["mergedMatchesMain"])
        self.assertTrue(report["tslRejection"]["verified"])

    def test_git_intervening_commit_detection_in_temp_repo(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            ext_dir = repo / "extensions/timescaledb"
            ext_dir.mkdir(parents=True)
            manifest = ext_dir / "extension.json"

            def git(*args: str) -> str:
                return subprocess.run(
                    ["git", "-C", str(repo), *args],
                    check=True,
                    capture_output=True,
                    text=True,
                ).stdout.strip()

            git("init")
            git("config", "user.email", "test@example.com")
            git("config", "user.name", "Test")
            manifest.write_text('{"name":"timescaledb","version":"2.32.3","watch":{"source":"github"}}\n', encoding="utf-8")
            git("add", ".")
            git("commit", "-m", "chore: candidate timescaledb 2.32.3 (#981)")
            merge_sha = git("rev-parse", "HEAD")

            manifest.write_text('{"name":"timescaledb","version":"2.32.3","watch":{"strategy":"releases"}}\n', encoding="utf-8")
            git("add", ".")
            git("commit", "-m", "feat(foundation): unify watch strategy (#1008)")

            merged_blob = MOD.resolve_manifest_blob(repo, merge_sha, "timescaledb")
            main_blob = MOD.resolve_manifest_blob(repo, "HEAD", "timescaledb")
            intervening = MOD.list_intervening_commits(repo, merge_sha, "HEAD", "timescaledb")
            self.assertNotEqual(merged_blob, main_blob)
            self.assertEqual(len(intervening), 1)
            self.assertIn("#1008", intervening[0]["subject"])

    def test_matching_blobs_report_match(self):
        sha = "a" * 40
        report = MOD.evaluate_provenance(
            extension="timescaledb",
            pr_blob=sha,
            merged_blob=sha,
            main_blob=sha,
            intervening_commits=[],
        )
        self.assertEqual(report["status"], "MATCH")
        self.assertEqual(report["remediation"], "PROCEED_ELIGIBLE")

    def test_pr_vs_merged_mismatch_holds(self):
        report = MOD.evaluate_provenance(
            extension="timescaledb",
            pr_blob="a" * 40,
            merged_blob="b" * 40,
            main_blob="b" * 40,
            intervening_commits=[],
        )
        self.assertEqual(report["status"], "BLOB_MISMATCH_HOLD")
        self.assertEqual(report["remediation"], "HOLD_FOR_CANONICAL_RECREATION")
        self.assertFalse(report["prMatchesMerged"])


if __name__ == "__main__":
    unittest.main()
