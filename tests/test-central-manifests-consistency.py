#!/usr/bin/env python3
"""Check the central T0-T3 evidence roster without inventing first releases."""

import importlib
import json
from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
readme_release = importlib.import_module("update-readme-release")

REL_MANIFESTS = Path("evidence/central-manifests")
MANIFEST_NAME = "central-zip-t0-t3-manifest.json"
HOST = Path(".github/workflows/central-manifest-host.yml")
# Only explicitly pinned unpublished declarations may be pending.
# Remove a pin when the first public receipt is registered.
PENDING_FIRST_RELEASE = {}
HOST_PATH = re.compile(
    r"(?m)^\s+path: evidence/central-manifests/([a-z][a-z0-9_]*)/central-zip-t0-t3-manifest\.json\s*$"
)


def required_manifests(root):
    """Only an explicit registered first-release pin with two empty links can be pending."""
    declared = {p.name for p in (root / "extensions").iterdir() if p.is_dir()}
    wanted = set(declared)
    fleet = json.loads((root / "metadata/automation-fleet.json").read_text(encoding="utf-8"))
    for name, pin in PENDING_FIRST_RELEASE.items():
        if name not in declared:
            raise ValueError(f"{name}: pending pin has no extension declaration")
        rows = [row for row in fleet["entries"] if row["repository"] == f"pgextwin/{name}"]
        if len(rows) != 1 or rows[0].get("mode") != "BUILD" or rows[0].get("candidateEnabled") is not True:
            raise ValueError(f"{name}: pending pin is not a registered build candidate")
        versions = []
        for filename in ("README.md", "README_ja.md"):
            _, display, url = readme_release.extract_release_cell(
                (root / filename).read_text(encoding="utf-8"),
                name, path_label=filename, allow_unpublished=True,
            )
            if display != url or (display and not readme_release.VERSION_RE.fullmatch(display)):
                raise ValueError(f"{name}: invalid release link in {filename}")
            versions.append(display)
        if versions[0] != versions[1]:
            raise ValueError(f"{name}: English and Japanese release status disagree")
        if not versions[0]:
            declaration = json.loads((root / "extensions" / name / "extension.json").read_text(encoding="utf-8"))
            upstream = declaration["upstream"]
            if declaration.get("name") != name or tuple(upstream.get(k) for k in ("repository", "ref", "commit")) != pin:
                raise ValueError(f"{name}: invalid pending first-release source pin")
            wanted.remove(name)
    return wanted


def individual_names(root):
    return {p.parent.name for p in (root / REL_MANIFESTS).glob(f"*/{MANIFEST_NAME}") if p.parent.name != "all"}


def aggregate_manifests(root):
    data = json.loads((root / REL_MANIFESTS / "all" / MANIFEST_NAME).read_text(encoding="utf-8"))
    by_extension = {item["extension"]: item for item in data}
    if len(data) != len(by_extension):
        raise ValueError("duplicate extension in aggregate manifest")
    return by_extension


def hosted_names(root):
    paths = HOST_PATH.findall((root / HOST).read_text(encoding="utf-8"))
    if len(paths) != len(set(paths)) or paths.count("all") != 1:
        raise ValueError("missing aggregate host path or duplicate manifest host path")
    return set(paths) - {"all"}


class CentralManifestsConsistencyTests(unittest.TestCase):
    def test_every_required_individual_manifest_and_no_pending_fake(self):
        self.assertSetEqual(individual_names(ROOT), required_manifests(ROOT))

    def test_aggregate_manifest_matches_every_required_individual_manifest(self):
        aggregate = aggregate_manifests(ROOT)
        wanted = required_manifests(ROOT)
        self.assertSetEqual(set(aggregate), wanted)
        for ext in wanted:
            individual = json.loads((ROOT / REL_MANIFESTS / ext / MANIFEST_NAME).read_text(encoding="utf-8"))
            self.assertEqual(aggregate[ext], individual, f"aggregate/individual drift for {ext}")

    def test_host_workflow_uploads_every_required_manifest_and_no_pending_fake(self):
        self.assertSetEqual(hosted_names(ROOT), required_manifests(ROOT))


class FirstReleaseStageTests(unittest.TestCase):
    def setUp(self):
        pending_pin = patch.dict(PENDING_FIRST_RELEASE, {
            "tdigest": ("tvondra/tdigest", "v1.4.7", "c0af713163e78fe7d7717559fd4862adcb8162d7"),
        }, clear=True)
        pending_pin.start()
        self.addCleanup(pending_pin.stop)
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.write("metadata/automation-fleet.json", json.dumps({
            "entries": [{"repository": "pgextwin/tdigest", "mode": "BUILD", "candidateEnabled": True}],
        }))
        self.write("extensions/tdigest/extension.json", json.dumps({
            "name": "tdigest",
            "upstream": dict(zip(("repository", "ref", "commit"), PENDING_FIRST_RELEASE["tdigest"])),
        }))
        self.write("extensions/existing/extension.json", "{}")
        self.readmes()
        self.evidence({"existing"}, {"existing"}, {"existing"})

    def write(self, name, value):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value, encoding="utf-8")

    def readmes(self, en="—", ja="—"):
        self.write("README.md", f"| `tdigest` | [README](extension) | {en} | tdigest |\n")
        self.write("README_ja.md", f"| `tdigest` | [README](extension) | {ja} | tdigest |\n")

    def evidence(self, individuals, aggregate, hosted):
        for path in (self.root / REL_MANIFESTS).glob(f"*/{MANIFEST_NAME}"):
            path.unlink()
        for name in individuals:
            self.write(REL_MANIFESTS / name / MANIFEST_NAME, json.dumps({"extension": name}))
        self.write(REL_MANIFESTS / "all" / MANIFEST_NAME,
                   json.dumps([{"extension": name} for name in sorted(aggregate)]))
        self.write(HOST, "\n".join(f"    path: {REL_MANIFESTS / name / MANIFEST_NAME}" for name in sorted(hosted | {"all"})))

    def actual_sets(self):
        return (individual_names(self.root), set(aggregate_manifests(self.root)), hosted_names(self.root))

    def test_unpublished_pin_keeps_all_old_checks_and_disallows_placeholder_evidence(self):
        wanted = required_manifests(self.root)
        self.assertEqual(wanted, {"existing"})
        self.assertTrue(all(names == wanted for names in self.actual_sets()))
        for i in range(3):
            sets = [set(wanted) for _ in range(3)]
            sets[i].add("tdigest")
            self.evidence(*sets)
            self.assertNotEqual(self.actual_sets()[i], wanted)

    def test_public_link_requires_all_three_evidence_surfaces(self):
        release = readme_release.format_release_cell("tdigest", "v1.4.7-windows.1")
        self.readmes(release, release)
        wanted = required_manifests(self.root)
        self.assertEqual(wanted, {"existing", "tdigest"})
        self.assertTrue(all(names != wanted for names in self.actual_sets()))
        self.evidence(wanted, wanted, wanted)
        self.assertTrue(all(names == wanted for names in self.actual_sets()))

    def test_disagreement_or_changed_pin_do_not_classify_as_unpublished(self):
        self.readmes(readme_release.format_release_cell("tdigest", "v1.4.7-windows.1"))
        with self.assertRaisesRegex(ValueError, "release status disagree"):
            required_manifests(self.root)
        self.readmes()
        self.write("extensions/tdigest/extension.json", json.dumps({"name": "tdigest", "upstream": {}}))
        with self.assertRaisesRegex(ValueError, "invalid pending first-release source pin"):
            required_manifests(self.root)

    def test_unknown_extension_has_no_unpublished_exception(self):
        self.write("extensions/new_unknown/extension.json", "{}")
        self.assertEqual(required_manifests(self.root), {"existing", "new_unknown"})
        self.assertNotIn("new_unknown", individual_names(self.root))


if __name__ == "__main__":
    unittest.main()
