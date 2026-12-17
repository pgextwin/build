#!/usr/bin/env python3
"""Verify 100% extension coverage and individual-to-aggregate parity for central T0-T3 manifests."""

import json
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parent.parent
EXTENSIONS_DIR = ROOT / "extensions"
MANIFESTS_DIR = ROOT / "evidence" / "central-manifests"
ALL_MANIFEST = MANIFESTS_DIR / "all" / "central-zip-t0-t3-manifest.json"
HOST_WORKFLOW = ROOT / ".github" / "workflows" / "central-manifest-host.yml"


class CentralManifestsConsistencyTests(unittest.TestCase):
    def test_all_extensions_have_individual_manifest(self):
        extensions = sorted(p.name for p in EXTENSIONS_DIR.iterdir() if p.is_dir())
        individual = sorted(
            p.parent.name
            for p in MANIFESTS_DIR.glob("*/central-zip-t0-t3-manifest.json")
            if p.parent.name != "all"
        )
        self.assertEqual(individual, extensions)

    def test_aggregate_manifest_matches_all_individual_manifests(self):
        extensions = sorted(p.name for p in EXTENSIONS_DIR.iterdir() if p.is_dir())
        aggregate = json.loads(ALL_MANIFEST.read_text(encoding="utf-8"))
        agg_by_ext = {item["extension"]: item for item in aggregate}
        self.assertEqual(len(aggregate), len(agg_by_ext), "Duplicate extension in aggregate manifest")
        self.assertEqual(sorted(agg_by_ext.keys()), extensions)
        for ext in extensions:
            ind = json.loads(
                (MANIFESTS_DIR / ext / "central-zip-t0-t3-manifest.json").read_text(encoding="utf-8")
            )
            self.assertEqual(
                agg_by_ext[ext],
                ind,
                f"Aggregate manifest drifted from individual manifest for {ext}",
            )

    def test_host_workflow_uploads_every_manifest(self):
        wf_text = HOST_WORKFLOW.read_text(encoding="utf-8")
        extensions = sorted(p.name for p in EXTENSIONS_DIR.iterdir() if p.is_dir())
        for ext in extensions:
            expected_path = f"evidence/central-manifests/{ext}/central-zip-t0-t3-manifest.json"
            self.assertIn(expected_path, wf_text, f"Missing upload step for {ext} in central-manifest-host.yml")
        self.assertIn("evidence/central-manifests/all/central-zip-t0-t3-manifest.json", wf_text)


if __name__ == "__main__":
    unittest.main()
