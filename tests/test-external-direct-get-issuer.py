#!/usr/bin/env python3
"""Hostile synthetics for Issue #112 genuine owner external GET-only issuer."""
import copy
from datetime import datetime, timezone
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

spec = importlib.util.spec_from_file_location(
    "direct_get_issuer",
    Path(__file__).resolve().parents[1] / "scripts/external-direct-get-issuer.py")
issuer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(issuer)
SHA = "a" * 40
BUILD = "pgextwin/build"


def env():
    return {
        "GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": BUILD,
        "GITHUB_REF": "refs/heads/main", "GITHUB_EVENT_NAME": "workflow_dispatch",
        "GITHUB_ACTOR": "ShutenOishi", "GITHUB_TRIGGERING_ACTOR": "ShutenOishi",
        "GITHUB_ACTOR_ID": "27071164", "GITHUB_RUN_ATTEMPT": "1",
        "GITHUB_SHA": SHA, "GITHUB_RUN_ID": "1234",
    }


def event(extension="pg_trickle"):
    return {
        "repository": {"full_name": BUILD},
        "inputs": {"extension": extension,
                   "operation": "ORIGINAL_PROVIDER_GET_ONLY"},
    }


def branch():
    return {"protected": True, "commit": {"sha": SHA}}


def run():
    return {
        "id": 1234, "event": "workflow_dispatch",
        "path": issuer.WORKFLOW, "head_branch": "main",
        "head_sha": SHA, "run_attempt": 1, "status": "in_progress",
        "conclusion": None, "repository": {"full_name": BUILD},
        "actor": {"login": "ShutenOishi", "id": 27071164},
        "triggering_actor": {"login": "ShutenOishi"},
    }


def fake_row():
    return {
        "sourceRepo": issuer.SOURCE_REPO,
        "assetId": issuer.ASSET_ID, "releaseId": issuer.RELEASE_ID,
        "assetName": "pg_trickle-0.108.3-pg18-windows-amd64.zip",
        "releaseTag": "v0.108.3",
        "targetEnvironment": "EDB PostgreSQL 18.6.5 Windows x64",
        "originalProviderUrl":
            "https://github.com/trickle-labs/pg-trickle/releases/download/v0.108.3/"
            "pg_trickle-0.108.3-pg18-windows-amd64.zip",
        "licenseUrl": "https://github.com/trickle-labs/pg-trickle/blob/v0.108.3/LICENSE",
        "noticeTreatment": "Original upstream Apache-2.0 LICENSE included, third party notice references remain user-visible.",
        "dependencyTreatment": "This is a GET-only request; user installs prerequisites separately with the upstream documentation.",
    }


class Tests(unittest.TestCase):
    def test_workflow_is_only_real_owner_dispatch_and_actions_expressions_parse(self):
        import yaml
        text = (Path(__file__).resolve().parents[1] /
                ".github/workflows/external-direct-get-issuer.yml").read_text("utf-8")
        # GitHub expressions must have exactly one closing pair, even when
        # they occur inside a path such as ${{ runner.temp }}/original.zip.
        for line in text.splitlines():
            if "${{" in line:
                self.assertEqual(line.count("${{"), line.count("}}"), line)
        doc = yaml.load(text, Loader=yaml.BaseLoader)
        self.assertEqual(set(doc["on"]), {"workflow_dispatch"})
        self.assertEqual(
            set(doc["on"]["workflow_dispatch"]["inputs"]),
            {"extension", "operation"})
        self.assertEqual(set(doc["jobs"]), {"issue-and-attest", "independent-verify",
                                            "propose-public-pin-pr"})
        self.assertEqual(
            doc["jobs"]["issue-and-attest"]["environment"],
            "external-direct-provider-publisher")
        self.assertNotIn("environment", doc["jobs"]["independent-verify"])
        self.assertEqual(
            doc["jobs"]["independent-verify"]["if"],
            "${{ needs['issue-and-attest'].result == 'success' }}")

    def test_owner_event_only_and_cohort_dispatch_retired(self):
        import yaml
        text = (Path(__file__).resolve().parents[1] /
                ".github/workflows/external-direct-get-issuer.yml").read_text("utf-8")
        doc = yaml.load(text, Loader=yaml.BaseLoader)
        self.assertEqual(set(doc["on"]), {"workflow_dispatch"})
        # E3 PR4 (J05 retirement): qualified_cohort is no longer dispatchable.
        self.assertEqual(doc["on"]["workflow_dispatch"]["inputs"]["extension"]["options"],
                         ["pg_trickle", "hypopg", "portalcorp_pgvector", "pglogical"])
        jobs = doc["jobs"]
        self.assertEqual(set(jobs),
                         {"issue-and-attest", "independent-verify", "propose-public-pin-pr"})
        self.assertEqual(jobs["issue-and-attest"]["environment"],
                         "external-direct-provider-publisher")
        self.assertNotIn("environment", jobs["independent-verify"])
        self.assertEqual(jobs["propose-public-pin-pr"]["environment"],
                         "external-direct-provider-publisher")
        verify = next(step for step in jobs["independent-verify"]["steps"]
                      if step.get("name") ==
                      "Independently verify exact Build/main signer and no-mirror operation")
        self.assertNotIn('elif len(d["records"]) in (5,7):', verify["run"])
        self.assertNotIn('elif len(d["records"]) == 11:', verify["run"])
        self.assertNotIn('reviewed_latest_majors', verify["run"])
        self.assertIn('gh attestation verify', verify["run"])
        fetch = next(step for step in jobs["issue-and-attest"]["steps"]
                     if step.get("name") == "Fetch only selected pinned original ZIP bytes privately")
        self.assertNotIn("reviewed_pg14_17", fetch["run"])
        self.assertNotIn("reviewed_pg18", fetch["run"])
        self.assertIn("bash scripts/external-direct-get-originals.sh", fetch["run"])
        self.assertNotIn("gh release", fetch["run"])
        proposal_job = jobs["propose-public-pin-pr"]["steps"][-1]
        self.assertNotIn("scripts/external-direct-get-qualified-cohort-pin-pr.py",
                      proposal_job["run"])
        self.assertNotIn("qualified_cohort", proposal_job["run"])

    def test_workflow_stages_nested_bundle_flat_and_fails_closed(self):
        import yaml
        text = (Path(__file__).resolve().parents[1] /
                ".github/workflows/external-direct-get-issuer.yml").read_text("utf-8")
        doc = yaml.load(text, Loader=yaml.BaseLoader)
        steps = doc["jobs"]["issue-and-attest"]["steps"]
        stage = next(s for s in steps if s.get("name") ==
                     "Stage signed metadata in a flat two-file artifact")
        upload = next(s for s in steps if s.get("name") ==
                      "Store short-lived signed METADATA only (no original ZIP)")
        self.assertEqual(upload["with"]["path"],
                         "${{ runner.temp }}/external-get-proof/")
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory)
            admission = temp / "external-get-admission.json"
            admission.write_bytes(b"subject bytes")
            nested = temp / "random-attest-dir"
            nested.mkdir()
            bundle = nested / "attestation.json"
            bundle.write_bytes(b"signature bundle bytes")
            e = {**os.environ, "RUNNER_TEMP": directory, "BUNDLE_PATH": str(bundle)}
            first = subprocess.run(["bash", "-c", stage["run"]], env=e,
                                   capture_output=True, text=True)
            self.assertEqual(first.returncode, 0, first.stderr)
            proof = temp / "external-get-proof"
            self.assertEqual({p.name for p in proof.iterdir()},
                             {"external-get-admission.json", "attestation.json"})
            self.assertEqual((proof / "external-get-admission.json").read_bytes(),
                             admission.read_bytes())
            self.assertEqual((proof / "attestation.json").read_bytes(),
                             bundle.read_bytes())
            # A previous staging directory or missing bundle cannot be accepted.
            again = subprocess.run(["bash", "-c", stage["run"]], env=e,
                                   capture_output=True, text=True)
            self.assertNotEqual(again.returncode, 0)
            e["BUNDLE_PATH"] = str(temp / "missing.json")
            missing = subprocess.run(["bash", "-c", stage["run"]], env=e,
                                     capture_output=True, text=True)
            self.assertNotEqual(missing.returncode, 0)

    def test_real_provider_helper_binding_no_network_or_credentials(self):
        # Exercises the exact two real Python modules, not a hand-written stub.
        # A stale mod.shared reference previously passed all issuer unit tests.
        api, jwt = issuer.load_external_app_helpers()
        self.assertTrue(callable(api))
        self.assertTrue(callable(jwt))
        self.assertEqual(api.__module__, "existing_publisher_probe")
        self.assertEqual(jwt.__module__, "existing_publisher_probe")
        self.assertFalse(hasattr(issuer, "shared"))

    def test_fixed_deny_stage_does_not_expose_exception_or_api_body(self):
        secret = "Bearer private-token and original API response body"
        self.assertEqual(
            issuer.denial_diagnostic("APP_SCOPE", issuer.Denied(secret)),
            "EXTERNAL_DIRECT_GET_ISSUER_DENY STAGE=APP_SCOPE CLASS=POLICY; "
            "no tokens or untrusted API payloads emitted")
        self.assertEqual(
            issuer.denial_diagnostic("APP_MODULE", AttributeError(secret)),
            "EXTERNAL_DIRECT_GET_ISSUER_DENY STAGE=APP_MODULE CLASS=RUNTIME; "
            "no tokens or untrusted API payloads emitted")
        self.assertEqual(
            issuer.denial_diagnostic(secret, RuntimeError(secret)),
            "EXTERNAL_DIRECT_GET_ISSUER_DENY STAGE=UNKNOWN CLASS=RUNTIME; "
            "no tokens or untrusted API payloads emitted")

    def test_genuine_original_owner_dispatch_can_pass_shape(self):
        self.assertEqual(
            issuer.validate_original_owner_run(env(), event(), branch(), run()),
            (SHA, 1234))

    def test_retired_qualified_cohort_dispatch_is_denied(self):
        # E3 PR4 (J05 retirement): the qualified_cohort re-issuance entrance is
        # closed in the shared owner-run validation, so even a genuine owner
        # dispatch shape cannot validate for the retired cohort.
        extension = "qualified_cohort"
        with self.assertRaisesRegex(issuer.Denied, r": unreviewed dispatch cohort$"):
            issuer.validate_original_owner_run(
                env(), event(extension), branch(), run(),
                expected_extension=extension)

    def test_forged_dispatch_or_source_denied(self):
        cases = {
            "GITHUB_ACTIONS": "false",
            "GITHUB_EVENT_NAME": "issue_comment",
            "GITHUB_REF": "refs/heads/feature",
            "GITHUB_ACTOR": "attacker",
            "GITHUB_ACTOR_ID": "1",
            "GITHUB_TRIGGERING_ACTOR": "attacker",
            "GITHUB_RUN_ATTEMPT": "2",
            "GITHUB_SHA": "wrong",
            "GITHUB_RUN_ID": "0",
        }
        for k, v in cases.items():
            with self.subTest(k=k):
                e = env()
                e[k] = v
                with self.assertRaises(issuer.Denied):
                    issuer.validate_original_owner_run(e, event(), branch(), run())
        for k, v in (
            ("id", 1235), ("event", "schedule"), ("path", "publish.yml"),
            ("run_attempt", 2), ("status", "completed"), ("conclusion", "success"),
            ("head_sha", "b" * 40), ("head_branch", "feature")
        ):
            with self.subTest(k=k):
                r = run()
                r[k] = v
                with self.assertRaises(issuer.Denied):
                    issuer.validate_original_owner_run(env(), event(), branch(), r)
        cases = [
            {"extension": "oracle_fdw", "operation": issuer.OPERATION},
            {"extension": "pg_trickle", "operation": "MIRROR"},
            {"extension": "pg_trickle", "operation": issuer.OPERATION,
             "downloadAuthorized": True},
        ]
        for inputs in cases:
            with self.subTest(inputs=inputs):
                ev = event()
                ev["inputs"] = inputs
                with self.assertRaises(issuer.Denied):
                    issuer.validate_original_owner_run(env(), ev, branch(), run())

    def test_unprotected_main_and_untrusted_actor_denied(self):
        b = branch()
        b["protected"] = False
        with self.assertRaises(issuer.Denied):
            issuer.validate_original_owner_run(env(), event(), b, run())
        r = run()
        r["actor"] = {"login": "bot", "id": 27071164}
        with self.assertRaises(issuer.Denied):
            issuer.validate_original_owner_run(env(), event(), branch(), r)
        r = run()
        r["triggering_actor"] = {"login": "bot"}
        with self.assertRaises(issuer.Denied):
            issuer.validate_original_owner_run(env(), event(), branch(), r)

    def test_strict_app_reuse_never_mints_or_writes(self):
        calls = []
        def api(method, route, jwt):
            calls.append((method, route))
            if route == "/app":
                return {"id": issuer.APP_ID,
                        "slug": "pgextwin-external-direct-publisher"}
            if route == f"/app/installations/{issuer.INSTALL_ID}":
                return {
                    "id": issuer.INSTALL_ID, "app_id": issuer.APP_ID,
                    "repository_selection": "selected",
                    "permissions": {"metadata": "read",
                                    "contents": "write", "pull_requests": "write"},
                    "suspended_at": None,
                    "account": {"login": "pgextwin"},
                }
            raise AssertionError("Never POST or use API outside app identity")
        issuer.verify_app_readonly("x" * 100, api=api,
                                   jwt=lambda key, id: "synthetic-JWT")
        self.assertEqual(calls, [
            ("GET", "/app"), ("GET", f"/app/installations/{issuer.INSTALL_ID}")])
        def bad_api(method, route, jwt):
            obj = api(method, route, jwt)
            if route == "/app":
                obj["id"] = 1
            return obj
        with self.assertRaises(issuer.Denied):
            issuer.verify_app_readonly("x" * 100, api=bad_api,
                                       jwt=lambda key, id: "synthetic-JWT")

    def test_manifest_is_exact_scoped_and_unsigned_until_oidc(self):
        data = issuer.make_manifest(
            build_sha=SHA, runid=1234, catalog_sha="b" * 40,
            row=fake_row(),
            proof={"bytes": issuer.ASSET_SIZE, "sha256": issuer.ASSET_SHA,
                   "zipMembers": 158},
            now=datetime(2026, 11, 7, tzinfo=timezone.utc))
        self.assertEqual(set(data), {
            "schemaVersion", "sourceKind", "issuerRepository", "issuerCommit",
            "catalogCommit", "issuerEvent", "issuerRunId", "issuerRunAttempt",
            "ownerActor", "ownerId", "publisherEnvironment", "publisherAppId",
            "approvedOperation", "issuedAt", "expiresAt", "downloadAuthorized",
            "mirrorAuthorized", "redistributionAuthorized", "records"})
        self.assertEqual(data["approvedOperation"], issuer.OPERATION)
        self.assertTrue(data["downloadAuthorized"])
        self.assertFalse(data["mirrorAuthorized"])
        self.assertFalse(data["redistributionAuthorized"])
        self.assertEqual(len(data["records"]), 1)
        self.assertEqual(data["records"][0]["assetId"], issuer.ASSET_ID)
        self.assertEqual(data["expiresAt"], "2026-11-08T00:00:00Z")
        for bad in ({"bytes": 1, "sha256": issuer.ASSET_SHA, "zipMembers": 158},
                    {"bytes": issuer.ASSET_SIZE, "sha256": "0" * 64, "zipMembers": 158},
                    {"bytes": issuer.ASSET_SIZE, "sha256": issuer.ASSET_SHA, "zipMembers": 0}):
            with self.assertRaises(issuer.Denied):
                issuer.make_manifest(build_sha=SHA, runid=1234,
                    catalog_sha="b" * 40, row=fake_row(), proof=bad,
                    now=datetime.now(timezone.utc))

    def test_original_zip_and_duplicate_keys_denied(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "not-the-original.zip"
            p.write_bytes(b"PK\x03\x04")
            with self.assertRaises(issuer.Denied):
                issuer.verify_original_zip(p)
        with self.assertRaises(issuer.Denied):
            issuer.no_duplicates([("downloadAuthorized", False),
                                  ("downloadAuthorized", True)])
        with self.assertRaises(issuer.Denied):
            issuer.gh_get("repos/pgextwin/catalog/releases/latest/download/fake.zip")


if __name__ == "__main__":
    unittest.main()

