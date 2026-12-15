#!/usr/bin/env python3
"""Tests for build.toolchain declaration, invoke-central-build.ps1, and isolation boundary."""
from __future__ import annotations

import copy
import importlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

central_ext = importlib.import_module("central-extension")
central_pkg = importlib.import_module("central-package")


def _sample_declaration():
    decl = json.loads((ROOT / "extensions" / "pg_bigm" / "extension.json").read_text(encoding="utf-8"))
    return copy.deepcopy(decl)


class BuildToolchainAndIsolationTests(unittest.TestCase):
    def test_toolchain_schema_accepts_valid_pgrx_and_rejects_invalid(self):
        validator = central_ext.load_validator()

        valid = _sample_declaration()
        valid["build"]["toolchain"] = {"kind": "pgrx", "pgrxVersion": "0.19.5"}
        self.assertEqual(central_ext.validate_declaration(valid, "pg_bigm", validator), [])

        valid_with_rust = _sample_declaration()
        valid_with_rust["build"]["toolchain"] = {
            "kind": "pgrx",
            "pgrxVersion": "0.19.5",
            "rustToolchain": "1.86.0",
        }
        self.assertEqual(central_ext.validate_declaration(valid_with_rust, "pg_bigm", validator), [])

        for label, bad_tc in [
            ("unknown kind", {"kind": "cmake", "pgrxVersion": "0.19.5"}),
            ("missing pgrxVersion", {"kind": "pgrx"}),
            ("bad semver", {"kind": "pgrx", "pgrxVersion": "0.19"}),
            ("extra property", {"kind": "pgrx", "pgrxVersion": "0.19.5", "extra": "x"}),
        ]:
            with self.subTest(label=label):
                bad = _sample_declaration()
                bad["build"]["toolchain"] = bad_tc
                self.assertTrue(central_ext.validate_declaration(bad, "pg_bigm", validator))

    def test_isolation_boundary_preserved_for_toolchain_extras(self):
        # Toolchain vars must NOT be in the ambient base allowlist.
        for var in ("CARGO_HOME", "RUSTUP_HOME", "LIBCLANG_PATH", "RUSTUP_TOOLCHAIN"):
            self.assertNotIn(var, central_pkg.ADAPTER_ENV_ALLOWLIST)

        base_env = {
            "PATH": "C:\\Windows\\System32",
            "GITHUB_TOKEN": "ghs_must_not_leak",
            "PUBLISHER_PRIVATE_KEY": "pem_must_not_leak",
            "CARGO_HOME": "C:\\ambient\\should_not_copy",
        }
        # Without explicit extra_values, CARGO_HOME is not pulled from parent env.
        env_plain = central_pkg.build_adapter_environment(base_env)
        self.assertNotIn("CARGO_HOME", env_plain)
        self.assertNotIn("GITHUB_TOKEN", env_plain)
        self.assertNotIn("PUBLISHER_PRIVATE_KEY", env_plain)

        # With explicit extra_values from trusted host, non-secret toolchain paths pass.
        extras = {
            "CARGO_HOME": "C:\\Users\\runneradmin\\.cargo",
            "RUSTUP_HOME": "C:\\Users\\runneradmin\\.rustup",
            "LIBCLANG_PATH": "C:\\Program Files\\LLVM\\bin",
        }
        env_tc = central_pkg.build_adapter_environment(base_env, extra_values=extras)
        self.assertEqual(env_tc["CARGO_HOME"], extras["CARGO_HOME"])
        self.assertEqual(env_tc["RUSTUP_HOME"], extras["RUSTUP_HOME"])
        self.assertEqual(env_tc["LIBCLANG_PATH"], extras["LIBCLANG_PATH"])
        self.assertNotIn("GITHUB_TOKEN", env_tc)

        # Credential-shaped or managed-home extras remain rejected fail-closed.
        for forbidden_key in ("GITHUB_TOKEN", "CARGO_REGISTRY_TOKEN", "USERPROFILE", "HOME"):
            with self.subTest(key=forbidden_key):
                with self.assertRaises(ValueError):
                    central_pkg.build_adapter_environment(base_env, extra_values={forbidden_key: "x"})

    def test_workflows_share_invoke_central_build_and_order(self):
        normal = (ROOT / ".github/workflows/build-extension.yml").read_text(encoding="utf-8")
        attested = (ROOT / ".github/workflows/central-extension-attested.yml").read_text(encoding="utf-8")
        self.assertIn("scripts/invoke-central-build.ps1", normal)
        self.assertIn("scripts/invoke-central-build.ps1", attested)

        entry = (ROOT / "scripts/invoke-central-build.ps1").read_text(encoding="utf-8")
        markers = [
            "Invoke-PackageLicenseVerification",
            "Initialize-PgrxToolchain",
            "run_adapter_script",
            "Resolve-WindowsPackage",
            "Copy-PackageFiles",
            "smokeTest",
            "Write-WindowsPackageStage",
            "finalize-package.ps1",
        ]
        positions = [entry.find(m) for m in markers]
        self.assertNotIn(-1, positions)
        self.assertEqual(positions, sorted(positions))


    def test_invoke_central_build_canonicalizes_embedded_intent(self):
        import json
        import re
        import subprocess
        import tempfile

        import importlib

        auth = importlib.import_module("central-signing-auth")
        contract = importlib.import_module("central-publisher-contract")
        caller_pin = auth.read_caller_pin(ROOT)
        self.assertEqual(caller_pin, contract.PIN)

        entry = (ROOT / "scripts/invoke-central-build.ps1").read_text(encoding="utf-8")
        pinned_entry = subprocess.check_output(
            ["git", "show", f"{caller_pin}:scripts/invoke-central-build.ps1"],
            cwd=ROOT, text=True, encoding="utf-8",
        )
        # Both HEAD and the pinned reusable signer revision must canonicalize intent JSON.
        for label, text in (("head", entry), ("pinned_signer", pinned_entry)):
            with self.subTest(source=label):
                self.assertNotIn("Copy-Item -LiteralPath $EmbedIntentPath", text)
                self.assertIn("auth.load_intent", text)
                self.assertIn("sort_keys=True", text)

        m = re.search(r"\$embedScript = @'\r?\n(.*?)\r?\n'@", entry, re.DOTALL)
        self.assertIsNotNone(m, "embedded intent canonicalizer script missing")
        embed_py = m.group(1)

        sample_intent = {
            "schema_version": 1,
            "mode": "m1-central-live-signing-nonpublishing",
            "repository": "pgextwin/build",
            "caller_workflow_path": ".github/workflows/central-signed-main.yml",
            "reusable_workflow_path": ".github/workflows/central-extension-attested.yml",
            "head_ref": "refs/heads/main",
            "reusable_pin_sha": "a" * 40,
            "authentic_event": "schedule",
            "actor_login": "github-actions[bot]",
            "head_sha": "b" * 40,
            "run_id": 123456,
            "run_attempt": 1,
            "run_invocation_uri": "https://github.com/pgextwin/build/actions/runs/123456/attempts/1",
            "extension_name": "pg_bigm",
            "extension_source_sha": "c" * 40,
            "upstream_tarball_sha256": "d" * 64,
            "issue_comment_id": None,
            "publishing_allowed": False,
        }
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            script_file = tmp_dir / "embed-intent.py"
            script_file.write_text(embed_py, encoding="utf-8")

            # Non-canonical formatting (reversed keys, compact spacing, CRLF) vs pretty JSON
            # must produce byte-for-byte identical canonical LF UTF-8 without BOM.
            src_a = tmp_dir / "intent-a.json"
            src_b = tmp_dir / "intent-b.json"
            dst_a = tmp_dir / "out-a.json"
            dst_b = tmp_dir / "out-b.json"
            reversed_intent = dict(reversed(list(sample_intent.items())))
            src_a.write_bytes((json.dumps(reversed_intent, separators=(",", ":")) + "\r\n").encode("utf-8"))
            src_b.write_bytes((json.dumps(sample_intent, indent=4) + "\n\n").encode("utf-8"))

            for src, dst in ((src_a, dst_a), (src_b, dst_b)):
                res = subprocess.run(
                    [sys.executable, str(script_file), str(ROOT / "scripts"), str(src), str(dst)],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(res.returncode, 0, res.stderr)

            bytes_a = dst_a.read_bytes()
            bytes_b = dst_b.read_bytes()
            self.assertEqual(bytes_a, bytes_b)
            self.assertFalse(bytes_a.startswith(b"\xef\xbb\xbf"))
            self.assertNotIn(b"\r", bytes_a)

            # UTF-8 BOM input must fail closed.
            src_bom = tmp_dir / "intent-bom.json"
            dst_bom = tmp_dir / "out-bom.json"
            src_bom.write_bytes(b"\xef\xbb\xbf" + json.dumps(sample_intent).encode("utf-8"))
            res_bom = subprocess.run(
                [sys.executable, str(script_file), str(ROOT / "scripts"), str(src_bom), str(dst_bom)],
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(res_bom.returncode, 0)
            self.assertFalse(dst_bom.exists())


if __name__ == "__main__":
    unittest.main()
