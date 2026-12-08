#!/usr/bin/env python3
"""Adversarial contract for exact pglogical 2.4.8-w1 four-PG owner-signed cohort.

Synthetics are deliberately NOT authentic signed permission; no GitHub calls.
"""
from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone
import importlib.util
import json
from pathlib import Path
import types
import unittest

ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / filename)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


issuer = load("pglogical_cohort_subject", "external-direct-get-pglogical-issuer.py")
proposer = load("pglogical_cohort_pr", "external-direct-get-pglogical-pin-pr.py")
NOW = datetime(2026, 12, 8, 12, 0, 0, tzinfo=timezone.utc)


def fake_subject():
    rows = []
    for pg, (aid, size, sha) in issuer.PINS.items():
        asset = f"pglogical-2.4.8-pg{pg}-w1-x64.zip"
        rows.append(({
            "pgMajor": pg,
            "targetEnvironment": (
                f"EDB PostgreSQL {pg}.15.0 Windows x64; original community "
                "pglogical 2.4.8-w1 x64 binary"
            ),
            "assetName": asset,
            "assetId": aid,
            "originalBytes": size,
            "originalSha256": sha,
            "originalProviderUrl": (
                f"https://github.com/{issuer.SOURCE}/releases/download/{issuer.TAG}/{asset}"
            ),
            "licenseUrl": issuer.PRODUCER_LICENSE_URL,
            "noticeTreatment": (
                f"Upstream COPYRIGHT: {issuer.UPSTREAM_COPYRIGHT_URL} ; "
                f"producer THIRD_PARTY_NOTICES: {issuer.PRODUCER_NOTICES_URL} ; "
                "original ZIP unmodified, MIRROR_DENY and REDISTRIBUTION_DENY."
            ),
            "dependencyTreatment": (
                f"Community pglogical 2.4.8-w1 PG{pg} ZIP from {issuer.SOURCE} "
                f"Run {issuer.PRODUCER_RUN_ID} passed Sigstore SLSA Provenance v1 "
                "and two-node Windows replication E2E; user supplies PostgreSQL runtime."
            ),
        }, {"zipCrc": "PASS"}))
    return issuer.manifest("a" * 40, 123456, "b" * 40, rows, NOW)


def fake_slsa_proof(asset_name, sha, *, run_id=issuer.PRODUCER_RUN_ID):
    return [{
        "verificationResult": {
            "statement": {
                "predicateType": issuer.PRODUCER_PREDICATE,
                "subject": [{"name": "release-assets/" + asset_name, "digest": {"sha256": sha}}],
                "predicate": {
                    "runDetails": {
                        "metadata": {
                            "invocationId": (
                                f"https://github.com/{issuer.SOURCE}/actions/runs/{run_id}/attempts/1"
                            )
                        }
                    }
                },
            }
        }
    }]


class PgLogicalCohortTests(unittest.TestCase):
    def test_complete_four_asset_shape_only_not_signed(self):
        d = fake_subject()
        self.assertEqual(len(d["records"]), 4)
        self.assertEqual([r["pgMajor"] for r in d["records"]], ["15", "16", "17", "18"])
        result = proposer.verify_pglogical_manifest(
            d, "a" * 40, "b" * 40, 123456, NOW + timedelta(minutes=1))
        self.assertEqual(result, NOW + timedelta(hours=24))
        self.assertFalse(d["mirrorAuthorized"])
        self.assertFalse(d["redistributionAuthorized"])
        self.assertTrue(d["downloadAuthorized"])
        self.assertEqual(d["issuerEvent"], "workflow_dispatch")

    def test_adversarial_manifest_denied(self):
        for case in (
            "mirror", "redistribution", "owner", "asset", "hash", "source",
            "missing", "duplicate", "reordered", "expired", "added",
            "publisher", "operation", "pg", "license_url",
            "notice_no_copyright", "notice_no_third_party", "dep_no_run",
        ):
            d = copy.deepcopy(fake_subject())
            if case == "mirror":
                d["mirrorAuthorized"] = True
            elif case == "redistribution":
                d["redistributionAuthorized"] = True
            elif case == "owner":
                d["ownerId"] = 2
            elif case == "asset":
                d["records"][1]["assetId"] = 1
            elif case == "hash":
                d["records"][2]["originalSha256"] = "0" * 64
            elif case == "source":
                d["records"][0]["sourceRepo"] = "laurenz/oracle_fdw"
            elif case == "missing":
                d["records"] = d["records"][:3]
            elif case == "duplicate":
                d["records"].append(copy.deepcopy(d["records"][0]))
            elif case == "reordered":
                d["records"] = list(reversed(d["records"]))
            elif case == "expired":
                d["expiresAt"] = "2020-01-01T00:00:00Z"
            elif case == "added":
                d["untrustedAuthorization"] = True
            elif case == "publisher":
                d["publisherEnvironment"] = "unreviewed"
            elif case == "operation":
                d["approvedOperation"] = "MIRROR"
            elif case == "pg":
                d["records"][0]["pgMajor"] = "14"
            elif case == "license_url":
                d["records"][0]["licenseUrl"] = "https://evil.invalid/LICENSE"
            elif case == "notice_no_copyright":
                d["records"][0]["noticeTreatment"] = (
                    f"Only {issuer.PRODUCER_NOTICES_URL} without upstream link " * 3
                )
            elif case == "notice_no_third_party":
                d["records"][0]["noticeTreatment"] = (
                    f"Only {issuer.UPSTREAM_COPYRIGHT_URL} without companion notices " * 3
                )
            elif case == "dep_no_run":
                d["records"][0]["dependencyTreatment"] = (
                    f"{issuer.SOURCE} without producer run id " * 4
                )
            with self.subTest(case=case), self.assertRaises(Exception):
                proposer.verify_pglogical_manifest(
                    d, "a" * 40, "b" * 40, 123456, NOW + timedelta(minutes=1))

    def test_producer_sigstore_verification_enforces_flags_and_statement(self):
        sha = issuer.PINS["18"][2]
        name = "pglogical-2.4.8-pg18-w1-x64.zip"
        captured_cmd = []

        def ok_runner(cmd, **kwargs):
            captured_cmd[:] = cmd
            return types.SimpleNamespace(
                returncode=0,
                stdout=json.dumps(fake_slsa_proof(name, sha)),
                stderr="",
            )

        checked = []

        def ok_statement(proof, filename, expected_sha):
            checked.append((filename, expected_sha, len(proof)))

        res = issuer.verify_producer_sigstore(
            Path("/tmp/pglogical-2.4.8-pg18-w1-x64.zip"), name, sha,
            verified_statement_fn=ok_statement, runner=ok_runner)
        self.assertEqual(res["signerWorkflow"], issuer.PRODUCER_SIGNER)
        self.assertEqual(res["providerRunId"], issuer.PRODUCER_RUN_ID)
        self.assertEqual(checked, [(name, sha, 1)])
        for required_flag in (
            "--repo", issuer.SOURCE,
            "--signer-workflow", issuer.PRODUCER_SIGNER,
            "--source-digest", issuer.TAG_COMMIT,
            "--source-ref", "refs/heads/main",
            "--predicate-type", issuer.PRODUCER_PREDICATE,
            "--deny-self-hosted-runners",
        ):
            self.assertIn(required_flag, captured_cmd)

        # Non-zero exit from gh attestation verify fails closed.
        with self.assertRaises(issuer.old.Denied):
            issuer.verify_producer_sigstore(
                Path("/tmp/x.zip"), name, sha,
                verified_statement_fn=ok_statement,
                runner=lambda cmd, **kw: types.SimpleNamespace(returncode=1, stdout="", stderr="err"))

        # Malformed JSON fails closed.
        with self.assertRaises(issuer.old.Denied):
            issuer.verify_producer_sigstore(
                Path("/tmp/x.zip"), name, sha,
                verified_statement_fn=ok_statement,
                runner=lambda cmd, **kw: types.SimpleNamespace(returncode=0, stdout="{bad", stderr=""))

        # Statement rejection propagates as Denied.
        def reject_statement(proof, filename, expected_sha):
            raise ValueError("signed subject differs")

        with self.assertRaises(issuer.old.Denied):
            issuer.verify_producer_sigstore(
                Path("/tmp/x.zip"), name, sha,
                verified_statement_fn=reject_statement, runner=ok_runner)

    def test_create_only_metadata_paths_and_write_allowlist(self):
        self.assertEqual(
            proposer.path_for(123456, "external-get-admission.json"),
            "external/signed-direct-get/pglogical/run-123456/external-get-admission.json")
        self.assertEqual(
            proposer.path_for(123456, "attestation.json"),
            "external/signed-direct-get/pglogical/run-123456/attestation.json")
        for bad_name in ("pglogical-2.4.8-pg18-w1-x64.zip", "../attestation.json", "setup.exe"):
            with self.assertRaises(Exception):
                proposer.path_for(123456, bad_name)

        for method, route in (
            ("POST", "/repos/pgextwin/catalog/git/refs"),
            ("POST", "/repos/pgextwin/catalog/pulls"),
            ("PUT", "/repos/pgextwin/catalog/contents/external/signed-direct-get/pglogical/run-123456/external-get-admission.json"),
            ("PUT", "/repos/pgextwin/catalog/contents/external/signed-direct-get/pglogical/run-123456/attestation.json"),
        ):
            proposer.allowed_write(method, route, 123456)
        for method, route in (
            ("PATCH", "/repos/pgextwin/catalog/git/refs/heads/main"),
            ("POST", "/repos/pgextwin/catalog/releases"),
            ("PUT", "/repos/pgextwin/catalog/contents/external/direct-get.json"),
            ("PUT", "/repos/pgextwin/catalog/contents/external/signed-direct-get/pglogical/run-999/attestation.json"),
        ):
            with self.subTest(method=method, route=route), self.assertRaises(Exception):
                proposer.allowed_write(method, route, 123456)

    def test_workflow_and_originals_binding_and_no_public_zip(self):
        import yaml

        wf_text = (ROOT / ".github/workflows/external-direct-get-issuer.yml").read_text("utf-8")
        doc = yaml.load(wf_text, Loader=yaml.BaseLoader)
        self.assertEqual(set(doc["on"]), {"workflow_dispatch"})
        inputs = doc["on"]["workflow_dispatch"]["inputs"]
        self.assertIn("pglogical", inputs["extension"]["options"])
        self.assertEqual(doc["jobs"]["issue-and-attest"]["environment"],
                         "external-direct-provider-publisher")
        self.assertEqual(doc["jobs"]["propose-public-pin-pr"]["environment"],
                         "external-direct-provider-publisher")
        self.assertNotIn("environment", doc["jobs"]["independent-verify"])
        self.assertIn("ORIGINAL_PGLOGICAL_DIR: ${{ runner.temp }}/original-pglogical", wf_text)
        self.assertIn("python3 scripts/external-direct-get-pglogical-issuer.py", wf_text)
        self.assertIn("python3 scripts/external-direct-get-pglogical-pin-pr.py", wf_text)
        self.assertIn('"$RUNNER_TEMP"/original-pglogical/*.zip', wf_text)
        self.assertNotIn("actions/upload-release-asset", wf_text)
        self.assertNotIn("gh release create", wf_text)

        issuer_src = (ROOT / "scripts/external-direct-get-pglogical-issuer.py").read_text("utf-8")
        self.assertIn("SOURCE_RECHECK", issuer_src)
        self.assertIn("gh", issuer_src)
        self.assertIn("--deny-self-hosted-runners", issuer_src)

        sh = (ROOT / "scripts/external-direct-get-originals.sh").read_text("utf-8")
        self.assertIn("pglogical)", sh)
        for aid, size, sha in issuer.PINS.values():
            self.assertIn(str(aid), sh)
            self.assertIn(str(size), sh)
            self.assertIn(sha, sh)
        self.assertNotIn("gh release upload", sh)
        self.assertNotIn("actions/upload-artifact", sh)


if __name__ == "__main__":
    unittest.main()
