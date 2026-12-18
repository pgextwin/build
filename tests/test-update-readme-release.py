#!/usr/bin/env python3
"""Standalone tests for scripts/update-readme-release.py and its workflow."""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "update-readme-release.py"
WORKFLOW = ROOT / ".github" / "workflows" / "update-readme-release.yml"
FLEET = ROOT / "metadata" / "automation-fleet.json"
README_EN = ROOT / "README.md"
README_JA = ROOT / "README_ja.md"


def load_module():
    spec = importlib.util.spec_from_file_location("update_readme_release", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


updater = load_module()


def copy_readmes(tmp: Path) -> tuple[Path, Path]:
    en = tmp / "README.md"
    ja = tmp / "README_ja.md"
    shutil.copyfile(README_EN, en)
    shutil.copyfile(README_JA, ja)
    return en, ja


class UpdateReadmeReleaseTests(unittest.TestCase):
    def test_all_53_fleet_extensions_exist_and_match_in_live_readmes(self):
        known = updater.load_known_extensions(FLEET)
        self.assertEqual(len(known), 53)
        en_text = README_EN.read_text(encoding="utf-8")
        ja_text = README_JA.read_text(encoding="utf-8")
        for ext in sorted(known):
            with self.subTest(extension=ext):
                en_cell, en_disp, en_url = updater.extract_release_cell(
                    en_text, ext, path_label="README.md", allow_unpublished=True
                )
                ja_cell, ja_disp, ja_url = updater.extract_release_cell(
                    ja_text, ext, path_label="README_ja.md", allow_unpublished=True
                )
                self.assertEqual(en_cell, ja_cell)
                self.assertEqual(en_disp, en_url)
                self.assertEqual(ja_disp, ja_url)
                if en_cell == updater.UNPUBLISHED_CELL:
                    self.assertEqual(en_disp, "")
                    self.assertEqual(ja_disp, "")
                else:
                    self.assertIsNotNone(updater.parse_release_tag(f"{ext}/{en_disp}", known))
                    self.assertEqual(en_cell, updater.format_release_cell(ext, en_disp))

    def test_transitions_unpublished_cell_to_published_release(self):
        with TemporaryDirectory() as tmpdir:
            en, ja = copy_readmes(Path(tmpdir))
            for path in (en, ja):
                text = path.read_text(encoding="utf-8")
                old_cell, _, _ = updater.extract_release_cell(
                    text, "anon", path_label=path.name, allow_unpublished=True
                )
                if old_cell != updater.UNPUBLISHED_CELL:
                    path.write_text(
                        text.replace(old_cell, updater.UNPUBLISHED_CELL, 1),
                        encoding="utf-8",
                        newline="\n",
                    )

            with self.assertRaises(updater.ReadmeUpdateError):
                updater.extract_release_cell(en.read_text(encoding="utf-8"), "anon")

            result = updater.update_readme_files(
                "anon/v3.4.0-windows.1", readme_en=en, readme_ja=ja, fleet_path=FLEET
            )
            self.assertEqual(result["status"], "updated")
            self.assertTrue(result["changed"])
            self.assertEqual(result["changed_files"], ["README.md", "README_ja.md"])
            self.assertEqual(
                result["previous"],
                {"en": updater.UNPUBLISHED_CELL, "ja": updater.UNPUBLISHED_CELL},
            )
            expected_cell = updater.format_release_cell("anon", "v3.4.0-windows.1")
            self.assertEqual(result["cell"], expected_cell)
            self.assertEqual(
                updater.extract_release_cell(en.read_text(encoding="utf-8"), "anon")[0],
                expected_cell,
            )
            self.assertEqual(
                updater.extract_release_cell(ja.read_text(encoding="utf-8"), "anon")[0],
                expected_cell,
            )

    def test_updates_only_target_cell_in_both_readmes(self):
        cases = [
            ("hypopg", "v1.4.7-windows.1"),
            ("pg_bigm", "v1.2-20261208-windows.2"),
            ("odbc_fdw", "v0.5.2.3-windows.2"),
            ("pg_textsearch", "v1.6.2-windows.1"),
            ("pgmq", "v1.13.3-windows.1"),
            ("system_stats", "v4.2-windows.1"),
            ("h3", "v4.2.4-windows.1"),
            ("duckdb_fdw", "v2.0.3-windows.1"),
            ("powa", "v5.3.1-windows.1"),
            ("index_advisor", "v0.2.2-windows.1"),
            ("rum", "v1.3.16-windows.1"),
            ("http", "v1.7.3-windows.1"),
            ("credcheck", "v6.1-windows.1"),
            ("roaringbitmap", "v1.3.1-windows.1"),
            ("pg_tle", "v1.5.4-windows.1"),
            ("pg_incremental", "v1.6.2-windows.1"),
            ("vector", "v1.0.1-windows.1"),
            ("timeseries", "v0.2.2-windows.1"),
            ("pg_dbms_metadata", "v1.1.1-windows.1"),
            ("pgfr_record", "v2.32.2-windows.1"),
            ("pgfr_analyze", "v2.32.2-windows.1"),
            ("pg_statviz", "v1.2.2-windows.1"),
            ("pgfaceting", "v0.2.1-windows.1"),
            ("pgbouncer_fdw", "v1.4.1-windows.1"),
            ("pgq", "v3.5.3-windows.1"),
            ("sslutils", "v1.4.3-windows.1"),
            ("timescaledb", "v2.32.3-windows.1"),
            ("pgaudit", "v19.1-windows.1"),
            ("wal2json", "v2.8-windows.10"),
        ]
        for ext, new_version in cases:
            with self.subTest(extension=ext, version=new_version):
                with TemporaryDirectory() as tmpdir:
                    en, ja = copy_readmes(Path(tmpdir))
                    before_en = en.read_bytes()
                    before_ja = ja.read_bytes()
                    # A release can eventually catch up to this test-only tag.
                    # Keep the target different so the test still exercises a write.
                    _, current, _ = updater.extract_release_cell(
                        before_en.decode("utf-8"), ext, path_label=en.name, allow_unpublished=True,
                    )
                    if current == new_version:
                        base, revision = new_version.rsplit("-windows.", 1)
                        new_version = f"{base}-windows.{int(revision) + 1}"

                    result = updater.update_readme_files(
                        f"{ext}/{new_version}",
                        readme_en=en,
                        readme_ja=ja,
                        fleet_path=FLEET,
                    )

                    self.assertEqual(result["status"], "updated")
                    self.assertTrue(result["changed"])
                    self.assertEqual(result["extension"], ext)
                    self.assertEqual(result["version"], new_version)
                    self.assertEqual(result["changed_files"], ["README.md", "README_ja.md"])

                    expected_cell = (
                        f"[`{new_version}`]"
                        f"(https://github.com/pgextwin/build/releases/tag/{ext}/{new_version})"
                    )
                    self.assertEqual(result["cell"], expected_cell)

                    after_en_bytes = en.read_bytes()
                    after_ja_bytes = ja.read_bytes()
                    # LF line endings preserved
                    self.assertNotIn(b"\r\n", after_en_bytes)
                    self.assertNotIn(b"\r\n", after_ja_bytes)

                    for label, before_b, after_b in (
                        ("README.md", before_en, after_en_bytes),
                        ("README_ja.md", before_ja, after_ja_bytes),
                    ):
                        before_lines = before_b.decode("utf-8").splitlines(keepends=True)
                        after_lines = after_b.decode("utf-8").splitlines(keepends=True)
                        self.assertEqual(len(before_lines), len(after_lines), label)

                        changed_indices = [
                            i for i, (b, a) in enumerate(zip(before_lines, after_lines)) if b != a
                        ]
                        self.assertEqual(len(changed_indices), 1, f"{label}: expected exactly 1 changed line")

                        idx = changed_indices[0]
                        b_cols = before_lines[idx].split("|")
                        a_cols = after_lines[idx].split("|")
                        self.assertEqual(len(b_cols), len(a_cols), label)
                        # Only column 3 (index 3 in split("|")) changed
                        for col_i in range(len(b_cols)):
                            if col_i == 3:
                                self.assertEqual(a_cols[col_i].strip(), expected_cell)
                            else:
                                self.assertEqual(b_cols[col_i], a_cols[col_i], f"{label} col {col_i}")

                    en_cell, en_disp, en_url = updater.extract_release_cell(
                        after_en_bytes.decode("utf-8"), ext
                    )
                    ja_cell, ja_disp, ja_url = updater.extract_release_cell(
                        after_ja_bytes.decode("utf-8"), ext
                    )
                    self.assertEqual(en_cell, ja_cell)
                    self.assertEqual(en_cell, expected_cell)
                    self.assertEqual(en_disp, new_version)
                    self.assertEqual(en_url, new_version)
                    self.assertEqual(ja_disp, new_version)
                    self.assertEqual(ja_url, new_version)

    def test_idempotent_rerun_produces_no_diff(self):
        with TemporaryDirectory() as tmpdir:
            en, ja = copy_readmes(Path(tmpdir))
            tag = "hypopg/v1.4.7-windows.1"

            first = updater.update_readme_files(tag, readme_en=en, readme_ja=ja, fleet_path=FLEET)
            self.assertEqual(first["status"], "updated")
            self.assertTrue(first["changed"])

            snap_en = en.read_bytes()
            snap_ja = ja.read_bytes()

            second = updater.update_readme_files(tag, readme_en=en, readme_ja=ja, fleet_path=FLEET)
            self.assertEqual(second["status"], "unchanged")
            self.assertFalse(second["changed"])
            self.assertEqual(second["changed_files"], [])
            self.assertEqual(en.read_bytes(), snap_en)
            self.assertEqual(ja.read_bytes(), snap_ja)

    def test_already_latest_in_repo_is_noop(self):
        with TemporaryDirectory() as tmpdir:
            en, ja = copy_readmes(Path(tmpdir))
            before_en = en.read_bytes()
            before_ja = ja.read_bytes()
            _, current_ver, _ = updater.extract_release_cell(
                before_en.decode("utf-8"), "hypopg"
            )
            result = updater.update_readme_files(
                f"hypopg/{current_ver}", readme_en=en, readme_ja=ja, fleet_path=FLEET
            )
            self.assertEqual(result["status"], "unchanged")
            self.assertFalse(result["changed"])
            self.assertEqual(en.read_bytes(), before_en)
            self.assertEqual(ja.read_bytes(), before_ja)

    def test_repairs_single_file_drift(self):
        with TemporaryDirectory() as tmpdir:
            en, ja = copy_readmes(Path(tmpdir))
            # Update only EN first by simulating drift in JA
            ja_text = ja.read_text(encoding="utf-8")
            _, current_ver, _ = updater.extract_release_cell(ja_text, "hypopg")
            drifted_ja = ja_text.replace(
                f"[`{current_ver}`](https://github.com/pgextwin/build/releases/tag/hypopg/{current_ver})",
                "[`v1.4.0-windows.1`](https://github.com/pgextwin/build/releases/tag/hypopg/v1.4.0-windows.1)",
                1,
            )
            ja.write_text(drifted_ja, encoding="utf-8", newline="\n")
            en_before = en.read_bytes()

            result = updater.update_readme_files(
                f"hypopg/{current_ver}", readme_en=en, readme_ja=ja, fleet_path=FLEET
            )
            self.assertEqual(result["status"], "updated")
            self.assertTrue(result["changed"])
            self.assertEqual(result["changed_files"], ["README_ja.md"])
            self.assertEqual(en.read_bytes(), en_before)
            self.assertEqual(
                updater.extract_release_cell(en.read_text(encoding="utf-8"), "hypopg")[0],
                updater.extract_release_cell(ja.read_text(encoding="utf-8"), "hypopg")[0],
            )

    def test_out_of_scope_tags_leave_files_untouched(self):
        out_of_scope = [
            "",
            "v1.4.6-windows.1",
            "unknown_ext/v1.0.0-windows.1",
            "pgvector/v0.8.0-windows.1",
            "Hypopg/v1.4.6-windows.1",
            "HYPOPG/v1.4.6-windows.1",
            "hypopg/v1.4.6",
            "hypopg/1.4.6-windows.1",
            "hypopg/v1.4.6-linux.1",
            "hypopg/v1.4.6-windows.0",
            "hypopg/v1.4.6-windows.-1",
            "hypopg/v1.4.6-windows.1.2",
            "hypopg/v1.4.6-rc1-windows.1",
            "hypopg/v1.4.6-windows.1-beta",
            "hypopg/v1.4.6-windows.1/extra",
            "hypopg/v1.4.6-windows.1\n",
            " hypopg/v1.4.6-windows.1",
            "../hypopg/v1.4.6-windows.1",
            "hypopg/v1-windows.1",
            "hypopg/v1.2.3.4.5-windows.1",
        ]
        with TemporaryDirectory() as tmpdir:
            en, ja = copy_readmes(Path(tmpdir))
            before_en = en.read_bytes()
            before_ja = ja.read_bytes()
            for tag in out_of_scope:
                with self.subTest(tag=tag):
                    result = updater.update_readme_files(
                        tag, readme_en=en, readme_ja=ja, fleet_path=FLEET
                    )
                    self.assertEqual(result["status"], "skipped")
                    self.assertFalse(result["changed"])
                    self.assertEqual(result["changed_files"], [])
                    self.assertEqual(en.read_bytes(), before_en)
                    self.assertEqual(ja.read_bytes(), before_ja)

    def test_fail_closed_atomic_on_missing_duplicate_or_malformed_row(self):
        with TemporaryDirectory() as tmpdir:
            # Missing row in README_ja.md must not modify README.md
            en, ja = copy_readmes(Path(tmpdir))
            en_before = en.read_bytes()
            ja_lines = [
                line for line in ja.read_text(encoding="utf-8").splitlines(keepends=True)
                if not line.startswith("| `hypopg` |")
            ]
            ja.write_text("".join(ja_lines), encoding="utf-8", newline="\n")
            with self.assertRaises(updater.ReadmeUpdateError):
                updater.update_readme_files(
                    "hypopg/v1.4.9-windows.1", readme_en=en, readme_ja=ja, fleet_path=FLEET
                )
            self.assertEqual(en.read_bytes(), en_before)

        with TemporaryDirectory() as tmpdir:
            # Duplicate row in README.md must fail without writing either file
            en, ja = copy_readmes(Path(tmpdir))
            ja_before = ja.read_bytes()
            lines = en.read_text(encoding="utf-8").splitlines(keepends=True)
            hypopg_line = next(l for l in lines if l.startswith("| `hypopg` |"))
            en.write_text("".join(lines + [hypopg_line]), encoding="utf-8", newline="\n")
            with self.assertRaises(updater.ReadmeUpdateError):
                updater.update_readme_files(
                    "hypopg/v1.4.9-windows.1", readme_en=en, readme_ja=ja, fleet_path=FLEET
                )
            self.assertEqual(ja.read_bytes(), ja_before)

        with TemporaryDirectory() as tmpdir:
            # Unexpected column 3 format must fail closed
            en, ja = copy_readmes(Path(tmpdir))
            ja_before = ja.read_bytes()
            en_text = en.read_text(encoding="utf-8")
            _, current_ver, _ = updater.extract_release_cell(en_text, "hypopg")
            broken = en_text.replace(
                f"[`{current_ver}`](https://github.com/pgextwin/build/releases/tag/hypopg/{current_ver})",
                "TBD",
                1,
            )
            en.write_text(broken, encoding="utf-8", newline="\n")
            with self.assertRaises(updater.ReadmeUpdateError):
                updater.update_readme_files(
                    "hypopg/v1.4.9-windows.1", readme_en=en, readme_ja=ja, fleet_path=FLEET
                )
            self.assertEqual(ja.read_bytes(), ja_before)

    def test_cli_update_check_skip_and_github_output(self):
        env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
        with TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            en, ja = copy_readmes(tmp)
            gh_out = tmp / "github_output.txt"

            # --check must not modify files
            before_en = en.read_bytes()
            before_ja = ja.read_bytes()
            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "--tag",
                    "hypopg/v1.5.0-windows.1",
                    "--fleet",
                    str(FLEET),
                    "--readme-en",
                    str(en),
                    "--readme-ja",
                    str(ja),
                    "--check",
                    "--json",
                ],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["status"], "updated")
            self.assertTrue(payload["changed"])
            self.assertEqual(en.read_bytes(), before_en)
            self.assertEqual(ja.read_bytes(), before_ja)

            # Real write + --github-output
            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "--tag",
                    "hypopg/v1.5.0-windows.1",
                    "--fleet",
                    str(FLEET),
                    "--readme-en",
                    str(en),
                    "--readme-ja",
                    str(ja),
                    "--github-output",
                    str(gh_out),
                    "--json",
                ],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            outputs = dict(
                line.split("=", 1) for line in gh_out.read_text(encoding="utf-8").splitlines()
            )
            self.assertEqual(
                outputs,
                {
                    "status": "updated",
                    "changed": "true",
                    "extension": "hypopg",
                    "version": "v1.5.0-windows.1",
                    "tag": "hypopg/v1.5.0-windows.1",
                },
            )

            # Out-of-scope tag exits 0 with status=skipped and changed=false
            gh_out_skip = tmp / "github_output_skip.txt"
            proc_skip = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "--tag",
                    "not_an_ext/v1.0.0",
                    "--fleet",
                    str(FLEET),
                    "--readme-en",
                    str(en),
                    "--readme-ja",
                    str(ja),
                    "--github-output",
                    str(gh_out_skip),
                    "--json",
                ],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(proc_skip.returncode, 0, proc_skip.stderr)
            skip_outputs = dict(
                line.split("=", 1) for line in gh_out_skip.read_text(encoding="utf-8").splitlines()
            )
            self.assertEqual(skip_outputs["status"], "skipped")
            self.assertEqual(skip_outputs["changed"], "false")

    def test_workflow_structure_and_security_contract(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        # Post-publication trigger only (not pre-publish)
        self.assertIn("release:\n    types: [published]", text)
        self.assertIn("github.event.release.draft == false", text)
        self.assertIn("github.event.release.prerelease == false", text)
        self.assertIn("cancel-in-progress: false", text)
        self.assertNotIn("pull_request_target", text)
        self.assertNotIn("write-all", text)

        # Every remote uses: must be pinned to a 40-char SHA with version comment
        uses_re = re.compile(r"^\s*uses:\s*([^\s#]+)(?:\s+#\s*(.*))?\s*$")
        for line in text.splitlines():
            m = uses_re.match(line)
            if not m:
                continue
            target, comment = m.groups()
            self.assertIn("@", target)
            dep, ref = target.rsplit("@", 1)
            self.assertRegex(ref, r"^[0-9a-f]{40}$")
            if dep.startswith("actions/"):
                self.assertIsNotNone(comment)
                self.assertRegex(comment, r"\bv\d+\.\d+\.\d+\b")

        # Never interpolate untrusted event/input expressions inline inside run: blocks
        try:
            import yaml
        except ImportError:
            yaml = None
        if yaml is not None:
            data = yaml.safe_load(text)
            self.assertIs(data["concurrency"]["cancel-in-progress"], False)
            for job in data["jobs"].values():
                for step in job.get("steps", []):
                    run_cmd = step.get("run", "")
                    if "${{" in run_cmd:
                        self.assertNotIn("github.event.", run_cmd)
                        self.assertNotIn("inputs.", run_cmd)

    def test_workflow_change_scope_guard_executes_against_git_tree(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("PyYAML is required to parse workflow YAML")

        data = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
        steps = data["jobs"]["update-readme"]["steps"]
        guard_steps = [
            step for step in steps if step.get("name") == "Verify only root README files were modified"
        ]
        self.assertEqual(len(guard_steps), 1)
        guard_run = guard_steps[0]["run"]
        # Regression check: never combine a pipe with a stdin heredoc for python3 -
        self.assertNotIn("| python3 - <<", guard_run)

        def run_guard(repo_dir: Path) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                ["bash", "--noprofile", "--norc", "-c", guard_run],
                cwd=repo_dir,
                capture_output=True,
                text=True,
                check=False,
            )

        with TemporaryDirectory() as tmpdir:
            repo = Path(tmpdir)
            for cmd in (
                ["git", "init", "-q"],
                ["git", "config", "user.name", "Test User"],
                ["git", "config", "user.email", "test@example.invalid"],
            ):
                subprocess.run(cmd, cwd=repo, check=True)
            (repo / "README.md").write_text("en v1\n", encoding="utf-8")
            (repo / "README_ja.md").write_text("ja v1\n", encoding="utf-8")
            (repo / "other.txt").write_text("keep\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)

            # 1. Clean working tree must fail closed.
            clean = run_guard(repo)
            self.assertNotEqual(clean.returncode, 0)
            self.assertIn("working tree is clean", clean.stderr)

            # 2. Modifying both root READMEs must pass.
            (repo / "README.md").write_text("en v2\n", encoding="utf-8")
            (repo / "README_ja.md").write_text("ja v2\n", encoding="utf-8")
            both = run_guard(repo)
            self.assertEqual(both.returncode, 0, both.stderr)
            self.assertIn("README.md", both.stdout)
            self.assertIn("README_ja.md", both.stdout)

            # 3. Single-file drift repair (only README_ja.md modified) must pass.
            subprocess.run(["git", "checkout", "--", "README.md"], cwd=repo, check=True)
            single = run_guard(repo)
            self.assertEqual(single.returncode, 0, single.stderr)

            # 4. Any unexpected untracked file must fail closed.
            (repo / "stray.txt").write_text("nope\n", encoding="utf-8")
            untracked = run_guard(repo)
            self.assertNotEqual(untracked.returncode, 0)
            self.assertIn("Unexpected git status entry", untracked.stderr)
            (repo / "stray.txt").unlink()

            # 5. Any unexpected tracked modification must fail closed.
            (repo / "other.txt").write_text("tampered\n", encoding="utf-8")
            other = run_guard(repo)
            self.assertNotEqual(other.returncode, 0)
            self.assertIn("Unexpected git status entry", other.stderr)
            subprocess.run(["git", "checkout", "--", "other.txt"], cwd=repo, check=True)

            # 6. Deleting an allowed README must fail closed.
            (repo / "README.md").unlink()
            deleted = run_guard(repo)
            self.assertNotEqual(deleted.returncode, 0)
            self.assertIn("Unexpected git status entry", deleted.stderr)


if __name__ == "__main__":
    unittest.main()
