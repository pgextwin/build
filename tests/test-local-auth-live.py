#!/usr/bin/env python3
"""Offline live-binding fixtures. RFC test signing only; no production key."""

import base64
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
from zipfile import ZipFile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
spec = importlib.util.spec_from_file_location("local_auth_live", ROOT / "scripts/local-auth-live.py")
live = importlib.util.module_from_spec(spec)
spec.loader.exec_module(live)
spec = importlib.util.spec_from_file_location(
    "foundation_fixtures", ROOT / "tests/test-verify-local-authorized-candidate.py")
fixtures = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixtures)
spec = importlib.util.spec_from_file_location(
    "local_auth_candidate", ROOT / "scripts/local-auth-candidate.py")
authority = importlib.util.module_from_spec(spec)
spec.loader.exec_module(authority)
issuance_transport = authority.load_script("local-auth-issuance")


def claim_file(claim):
    raw = live.verifier.canonical_json(claim)
    return {"type": "file", "path": "claim.json", "encoding": "base64", "size": len(raw),
            "sha": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(),
            "content": base64.b64encode(raw).decode() + "\n"}


class LiveBindingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixtures.TicketTests.setUpClass()

    def setUp(self):
        self.ticket = copy.deepcopy(fixtures.TicketTests.template_ticket)
        self.policy = copy.deepcopy(fixtures.TicketTests.template_policy)
        # Only the fixture key is used. Production key bytes are never available.
        self.policy["issuerKeyId"] = self.ticket["issuerKeyId"] = live.ISSUER_KEY_ID
        fixtures.sign_ticket(self.ticket)
        self.inputs = fixtures.TicketTests.inputs
        self.now = fixtures.TicketTests.now
        self.fleet = {self.ticket["repository"]}
        self.issuance = {
            "repository": live.ISSUER_REPOSITORY, "mainSha": "a" * 40,
            "workflowPath": live.ISSUER_WORKFLOW, "workflowId": 421122469,
            "runId": 44054867827, "claimCommitSha": "b" * 40,
            "requestId": self.ticket["requestId"],
            "ticketSha256": hashlib.sha256(live.verifier.canonical_json(self.ticket)).hexdigest(),
        }
        self.claim = {
            "requestId": self.ticket["requestId"], "ticketSha256": self.issuance["ticketSha256"],
            "issuerRepository": live.ISSUER_REPOSITORY, "issuerRunId": str(self.issuance["runId"]),
            "issuerRunAttempt": "1", "operation": "candidate", "recordedAt": "2026-11-17T12:00:00Z",
        }
        repository = {"id": 12345, "full_name": live.ISSUER_REPOSITORY, "default_branch": "main"}
        self.facts = {
            "repository": repository,
            "main": {"ref": "refs/heads/main", "object": {"type": "commit", "sha": "a" * 40}},
            "run": {"id": self.issuance["runId"], "repository": copy.deepcopy(repository),
                    "head_repository": copy.deepcopy(repository), "path": live.ISSUER_WORKFLOW,
                    "workflow_id": self.issuance["workflowId"], "run_attempt": 1,
                    "head_sha": "a" * 40, "head_branch": "main", "event": "workflow_dispatch",
                    "status": "completed", "conclusion": "success"},
            "workflow": {"id": self.issuance["workflowId"], "path": live.ISSUER_WORKFLOW},
            "claimRef": {"ref": "refs/claims/" + self.ticket["requestId"],
                         "object": {"type": "commit", "sha": "b" * 40}},
            "claimFile": claim_file(self.claim),
        }

    def verify(self, **kwargs):
        arguments = dict(ticket_obj=self.ticket, inputs_bytes=self.inputs, policy=self.policy,
                         fleet_repositories=self.fleet, now=self.now,
                         issuance_policy=self.issuance, facts=self.facts)
        arguments.update(kwargs)
        return live.verify_live_binding(**arguments)

    def rejected(self, code, **kwargs):
        with self.assertRaises(live.verifier.TicketRejected) as caught:
            self.verify(**kwargs)
        self.assertEqual(caught.exception.code, code)

    def test_positive_offline_evidence_has_no_authority_or_side_effects(self):
        before = copy.deepcopy((self.ticket, self.policy, self.issuance, self.facts))
        with patch("socket.socket", side_effect=AssertionError("network")), \
                patch("subprocess.Popen", side_effect=AssertionError("subprocess")), \
                patch("builtins.open", side_effect=AssertionError("file write")):
            result = self.verify()
        self.assertEqual(result["status"], "VERIFIED_LIVE_BINDING_ONLY")
        self.assertIs(result["authorized"], False)
        self.assertIs(result["publication"], False)
        self.assertEqual(result["issuerRunId"], self.issuance["runId"])
        self.assertEqual(result["claimCommitSha"], self.issuance["claimCommitSha"])
        self.assertEqual(before, (self.ticket, self.policy, self.issuance, self.facts))

    def test_candidate_gate_matches_fresh_plan_and_live_issuance(self):
        self.policy["mode"] = "ENFORCE"
        with patch.object(authority.live, "fetch_live_facts", return_value=self.facts) as fetch:
            prepared = (self.policy, self.fleet, {"targetMainSha": self.ticket["targetMainSha"]},
                        self.inputs)
            authorize = lambda current: authority.authorize(
                self.ticket, self.inputs, self.issuance, current, now=self.now)
            self.assertEqual(authorize(prepared)["status"], "AUTHORIZED_CANDIDATE")
            self.assertFalse(authorize(prepared)["publication"])
            self.assertEqual(fetch.call_count, 2)
            with self.assertRaisesRegex(authority.verifier.TicketRejected, "CANDIDATE_BINDING_MISMATCH"):
                authorize((*prepared[:3], b"{}"))
            self.facts["run"]["conclusion"] = "failure"
            with self.assertRaisesRegex(authority.verifier.TicketRejected, "ISSUER_RUN_NOT_SUCCESSFUL"):
                authorize(prepared)
            self.policy["mode"] = "DENY"
            fetch.reset_mock()
            with self.assertRaisesRegex(authority.verifier.TicketRejected, "DENY_MODE"):
                authorize(prepared)
            fetch.assert_not_called()

    def test_dispatch_uses_exact_run_and_checks_private_zip_bytes(self):
        ticket_raw = live.verifier.canonical_json(self.ticket)
        claim = {"status": "CLAIM_CREATED", "requestId": self.ticket["requestId"],
                 "ticketSha256": self.issuance["ticketSha256"],
                 "commit": self.issuance["claimCommitSha"]}
        stream = io.BytesIO()
        with ZipFile(stream, "w") as artifact_zip:
            artifact_zip.writestr("ticket.json", ticket_raw)
            artifact_zip.writestr("inputs.json", self.inputs)
            artifact_zip.writestr("claim-result.json", json.dumps(claim))
        artifact = stream.getvalue()
        prefix = issuance_transport.PREFIX
        workflow = prefix + "/actions/workflows/" + str(issuance_transport.WORKFLOW_ID)
        run = prefix + "/actions/runs/" + str(self.issuance["runId"])
        metadata = {"id": 1234, "size_in_bytes": len(artifact), "expired": False,
                    "workflow_run": {"id": self.issuance["runId"]},
                    "digest": "sha256:" + hashlib.sha256(artifact).hexdigest(),
                    "name": issuance_transport.ARTIFACT}
        responses = {
            workflow: {"path": live.ISSUER_WORKFLOW, "state": "active"},
            prefix + "/git/ref/heads/main": self.facts["main"],
            workflow + "/dispatches": {"workflow_run_id": self.issuance["runId"]},
            run: {"status": "completed", "conclusion": "success"},
            run + "/artifacts?per_page=100": {"total_count": 1, "artifacts": [metadata]},
            prefix + "/actions/artifacts/1234/zip": artifact,
        }

        def request(endpoint, *, payload=None):
            if payload is not None:
                self.assertEqual(endpoint, workflow + "/dispatches")
                self.assertEqual(payload["inputs"]["consumer_run_id"], "17")
            value = responses[endpoint]
            return value if type(value) is bytes else json.dumps(value).encode()

        with patch.dict("os.environ", {"LOCAL_AUTH_ISSUER_TOKEN": "offline"}), patch.object(
                issuance_transport, "request", side_effect=request):
            args = (self.ticket["repository"], self.ticket["targetMainSha"], 17, live.verifier)
            self.assertEqual(issuance_transport.receive(*args), (self.ticket, self.inputs, self.issuance))
            metadata["digest"] = "sha256:" + "0" * 64
            with self.assertRaisesRegex(ValueError, "artifact bytes differ"):
                issuance_transport.receive(*args)

    def test_central_dispatch_passes_extension_and_rejects_invalid_combinations(self):
        central_ticket = copy.deepcopy(self.ticket)
        central_ticket["repository"] = authority.BUILD
        fixtures.sign_ticket(central_ticket)
        ticket_raw = live.verifier.canonical_json(central_ticket)
        ticket_sha = hashlib.sha256(ticket_raw).hexdigest()
        central_issuance = dict(self.issuance, ticketSha256=ticket_sha)
        claim = {"status": "CLAIM_CREATED", "requestId": central_ticket["requestId"],
                 "ticketSha256": ticket_sha, "commit": central_issuance["claimCommitSha"]}
        stream = io.BytesIO()
        with ZipFile(stream, "w") as artifact_zip:
            artifact_zip.writestr("ticket.json", ticket_raw)
            artifact_zip.writestr("inputs.json", self.inputs)
            artifact_zip.writestr("claim-result.json", json.dumps(claim))
        artifact = stream.getvalue()
        prefix = issuance_transport.PREFIX
        workflow = prefix + "/actions/workflows/" + str(issuance_transport.WORKFLOW_ID)
        run = prefix + "/actions/runs/" + str(central_issuance["runId"])
        metadata = {"id": 1234, "size_in_bytes": len(artifact), "expired": False,
                    "workflow_run": {"id": central_issuance["runId"]},
                    "digest": "sha256:" + hashlib.sha256(artifact).hexdigest(),
                    "name": issuance_transport.ARTIFACT}
        responses = {
            workflow: {"path": live.ISSUER_WORKFLOW, "state": "active"},
            prefix + "/git/ref/heads/main": self.facts["main"],
            workflow + "/dispatches": {"workflow_run_id": central_issuance["runId"]},
            run: {"status": "completed", "conclusion": "success"},
            run + "/artifacts?per_page=100": {"total_count": 1, "artifacts": [metadata]},
            prefix + "/actions/artifacts/1234/zip": artifact,
        }
        dispatched = []

        def request(endpoint, *, payload=None):
            if payload is not None:
                dispatched.append(payload)
            value = responses[endpoint]
            return value if type(value) is bytes else json.dumps(value).encode()

        with patch.dict("os.environ", {"LOCAL_AUTH_ISSUER_TOKEN": "offline"}), patch.object(
                issuance_transport, "request", side_effect=request) as mock_req:
            result = issuance_transport.receive(
                authority.BUILD, central_ticket["targetMainSha"], 17, live.verifier,
                extension="pg_permissions")
            self.assertEqual(result, (central_ticket, self.inputs, central_issuance))
            self.assertEqual(len(dispatched), 1)
            self.assertEqual(dispatched[0]["inputs"], {
                "operation": "candidate", "repository": authority.BUILD,
                "target_main_sha": central_ticket["targetMainSha"],
                "consumer_run_id": "17", "extension": "pg_permissions",
            })

            mock_req.reset_mock()
            for bad_ext in (None, "", "../build", "../pg_permissions", "pg_permissions/sub", "COM1", ".."):
                with self.subTest(central_bad_extension=bad_ext):
                    with self.assertRaisesRegex(ValueError, "valid extension name"):
                        issuance_transport.receive(
                            authority.BUILD, central_ticket["targetMainSha"], 17, live.verifier,
                            extension=bad_ext)
            for legacy_ext in ("pg_permissions", "", "../build"):
                with self.subTest(legacy_extension=legacy_ext):
                    with self.assertRaisesRegex(ValueError, "does not accept extension"):
                        issuance_transport.receive(
                            "pgextwin/pg_permissions", central_ticket["targetMainSha"], 17,
                            live.verifier, extension=legacy_ext)
            mock_req.assert_not_called()

    def test_central_versioned_sources_verifies_prefixed_license_bytes(self):
        upstream = "cybertec-postgresql/pg_permissions"
        target_sha, upstream_sha = "1" * 40, "2" * 40
        license_bytes = b"PostgreSQL License for pg_permissions\n"
        pkg_bytes = b"Packaging Notice\n"
        pkg_sha = hashlib.sha256(pkg_bytes).hexdigest()
        entry = {
            "major": 17, "upstreamCommit": upstream_sha, "upstreamRef": "REL_1_6",
            "upstreamVersion": "1.6",
            "licenseFiles": [
                {"repositoryPath": "licenses/LICENSE", "upstreamPath": "LICENSE"},
                {"origin": "packaging", "repositoryPath": "licenses/NOTICE", "sha256": pkg_sha},
            ],
        }
        files = {
            (upstream, "LICENSE", upstream_sha): license_bytes,
            (authority.BUILD, "extensions/pg_permissions/licenses/LICENSE", target_sha): license_bytes,
            (authority.BUILD, "extensions/pg_permissions/licenses/NOTICE", target_sha): pkg_bytes,
        }
        requested_paths = []

        def read_file(fetch, repo, path, sha):
            requested_paths.append((repo, path, sha))
            raw = files[(repo, path, sha)]
            return {"path": path, "encoding": "base64", "size": len(raw),
                    "sha": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(),
                    "content": base64.b64encode(raw).decode()}

        ext_obj = {"name": "pg_permissions", "upstream": {"repository": upstream}}
        with patch.object(authority, "build_matrix", return_value=("true", [entry])), patch.object(
                authority, "file_at", side_effect=read_file):
            sources = authority.versioned_sources(
                ext_obj, authority.BUILD, target_sha, None, self.now, extension_name="pg_permissions")
            self.assertEqual(sources[0]["licenses"][0]["sha256"], hashlib.sha256(license_bytes).hexdigest())
            self.assertEqual(sources[0]["licenses"][0]["repositoryPath"], "licenses/LICENSE")
            self.assertIn((authority.BUILD, "extensions/pg_permissions/licenses/LICENSE", target_sha),
                          requested_paths)
            self.assertIn((authority.BUILD, "extensions/pg_permissions/licenses/NOTICE", target_sha),
                          requested_paths)

            files[(authority.BUILD, "extensions/pg_permissions/licenses/LICENSE", target_sha)] = b"Tampered\n"
            with self.assertRaisesRegex(authority.verifier.TicketRejected, "VERSIONED_LICENSE_MISMATCH"):
                authority.versioned_sources(
                    ext_obj, authority.BUILD, target_sha, None, self.now, extension_name="pg_permissions")

            for bad_ext in (None, "", "../build", "../pg_permissions", "COM1"):
                with self.subTest(bad_ext=bad_ext):
                    with self.assertRaisesRegex(authority.verifier.TicketRejected, "INVALID_CENTRAL_EXTENSION"):
                        authority.versioned_sources(
                            {"upstream": {"repository": upstream}}, authority.BUILD, target_sha,
                            None, self.now, extension_name=bad_ext)
            with self.assertRaisesRegex(authority.verifier.TicketRejected, "INVALID_CENTRAL_EXTENSION"):
                authority.versioned_sources(
                    ext_obj, "pgextwin/pg_permissions", target_sha, None, self.now,
                    extension_name="pg_permissions")

    def test_pgtap_license_is_compared_at_the_signed_source_commit(self):
        repository = "pgextwin/pgtap"
        upstream = "theory/pgtap"
        target_sha, upstream_sha = "1" * 40, "2" * 40
        entry = {"major": 17, "upstreamCommit": upstream_sha, "upstreamRef": "v1.3.4",
                 "upstreamVersion": "1.3.4", "licenseFiles": [
                     {"repositoryPath": "LICENSE", "upstreamPath": "README.md"}]}
        heading = b"Copyright and License\n---------------------\n\n"
        license_bytes = b"fixture license\n"
        files = {(upstream, "README.md", upstream_sha): b"About\n\n" + heading + license_bytes,
                 (repository, "LICENSE", target_sha): license_bytes}

        def read_file(fetch, repo, path, sha):
            raw = files[(repo, path, sha)]
            return {"path": path, "encoding": "base64", "size": len(raw),
                    "sha": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(),
                    "content": base64.b64encode(raw).decode()}

        with patch.object(authority, "build_matrix", return_value=("false", [entry])), patch.object(
                authority, "file_at", side_effect=read_file):
            args = ({"upstream": {"repository": upstream}}, repository, target_sha, None, self.now)
            sources = authority.versioned_sources(*args)
            self.assertEqual(sources[0]["licenses"][0]["sha256"], hashlib.sha256(license_bytes).hexdigest())
            files[(upstream, "README.md", upstream_sha)] += b"unexpected suffix\n"
            with self.assertRaisesRegex(authority.verifier.TicketRejected, "VERSIONED_LICENSE_MISMATCH"):
                authority.versioned_sources(*args)

    def test_central_pgtap_license_verifies_upstream_start_marker(self):
        upstream = "theory/pgtap"
        target_sha, upstream_sha = "1" * 40, "2" * 40
        prefix = b"pgTAP\n=====\n\nIntro\n\nCopyright and License\n---------------------\n\n"
        license_bytes = b"Copyright (c) 2008-2024 David E. Wheeler.\nPostgreSQL License.\n"
        mapping = {
            "repositoryPath": "licenses/LICENSE",
            "upstreamPath": "README.md",
            "upstreamStartMarker": "Copyright (c)",
        }
        entry = {
            "major": 17,
            "upstreamCommit": upstream_sha,
            "upstreamRef": "v1.3.4",
            "upstreamVersion": "1.3.4",
            "licenseFiles": [mapping],
        }
        files = {
            (upstream, "README.md", upstream_sha): prefix + license_bytes,
            (authority.BUILD, "extensions/pgtap/licenses/LICENSE", target_sha): license_bytes,
        }

        def read_file(fetch, repo, path, sha):
            raw = files[(repo, path, sha)]
            return {"path": path, "encoding": "base64", "size": len(raw),
                    "sha": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(),
                    "content": base64.b64encode(raw).decode()}

        ext_obj = {"name": "pgtap", "upstream": {"repository": upstream}}
        with patch.object(authority, "build_matrix", return_value=("true", [entry])), patch.object(
                authority, "file_at", side_effect=read_file):
            sources = authority.versioned_sources(
                ext_obj, authority.BUILD, target_sha, None, self.now, extension_name="pgtap")
            self.assertEqual(sources[0]["licenses"][0]["sha256"], hashlib.sha256(license_bytes).hexdigest())
            self.assertEqual(sources[0]["licenses"][0]["repositoryPath"], "licenses/LICENSE")
            self.assertEqual(sources[0]["licenses"][0]["upstreamStartMarker"], "Copyright (c)")

            files[(authority.BUILD, "extensions/pgtap/licenses/LICENSE", target_sha)] = license_bytes + b"tampered\n"
            with self.assertRaisesRegex(authority.verifier.TicketRejected, "VERSIONED_LICENSE_MISMATCH"):
                authority.versioned_sources(
                    ext_obj, authority.BUILD, target_sha, None, self.now, extension_name="pgtap")
            files[(authority.BUILD, "extensions/pgtap/licenses/LICENSE", target_sha)] = license_bytes

            files[(upstream, "README.md", upstream_sha)] = b"pgTAP\n=====\n\nNo license marker here.\n"
            with self.assertRaisesRegex(authority.verifier.TicketRejected, "VERSIONED_LICENSE_MISMATCH"):
                authority.versioned_sources(
                    ext_obj, authority.BUILD, target_sha, None, self.now, extension_name="pgtap")
            files[(upstream, "README.md", upstream_sha)] = prefix + license_bytes

            for bad_marker in ("", None, 123):
                with self.subTest(bad_marker=bad_marker):
                    mapping["upstreamStartMarker"] = bad_marker
                    with self.assertRaisesRegex(authority.verifier.TicketRejected, "INVALID_LICENSE_START_MARKER"):
                        authority.versioned_sources(
                            ext_obj, authority.BUILD, target_sha, None, self.now, extension_name="pgtap")

    def test_packaging_and_build_licenses_are_checked_at_target_sha(self):
        repository = "pgextwin/pldebugger"
        upstream = "EnterpriseDB/pldebugger"
        target_sha, upstream_sha = "1" * 40, "2" * 40
        readme_bytes = b"pldebugger README\n"
        pkg_license = b"Artistic License 2.0\n"
        build_notice = b"PostgreSQL License\n"
        pkg_sha = hashlib.sha256(pkg_license).hexdigest()
        build_sha = hashlib.sha256(build_notice).hexdigest()
        entry = {
            "major": 17,
            "upstreamCommit": upstream_sha,
            "upstreamRef": "v1.10",
            "upstreamVersion": "1.10",
            "licenseFiles": [
                {"repositoryPath": "README-pldebugger.md", "upstreamPath": "README-pldebugger.md"},
                {"origin": "packaging", "repositoryPath": "LICENSE", "sha256": pkg_sha},
                {
                    "origin": "build",
                    "repositoryPath": "licenses/COPYRIGHT.postgresql",
                    "generatedSource": "upstream",
                    "generatedPath": "POSTGRESQL-COPYRIGHT",
                    "sha256": build_sha,
                },
            ],
        }
        files = {
            (upstream, "README-pldebugger.md", upstream_sha): readme_bytes,
            (repository, "README-pldebugger.md", target_sha): readme_bytes,
            (repository, "LICENSE", target_sha): pkg_license,
            (repository, "licenses/COPYRIGHT.postgresql", target_sha): build_notice,
        }

        def read_file(fetch, repo, path, sha):
            raw = files[(repo, path, sha)]
            return {
                "path": path,
                "encoding": "base64",
                "size": len(raw),
                "sha": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(),
                "content": base64.b64encode(raw).decode(),
            }

        with patch.object(authority, "build_matrix", return_value=("true", [entry])), patch.object(
                authority, "file_at", side_effect=read_file):
            args = ({"upstream": {"repository": upstream}}, repository, target_sha, None, self.now)
            sources = authority.versioned_sources(*args)
            self.assertEqual(len(sources[0]["licenses"]), 3)
            self.assertEqual(sources[0]["licenses"][1]["sha256"], pkg_sha)
            self.assertEqual(sources[0]["licenses"][2]["sha256"], build_sha)

            entry["licenseFiles"][1]["sha256"] = "0" * 64
            with self.assertRaisesRegex(authority.verifier.TicketRejected, "VERSIONED_LICENSE_MISMATCH"):
                authority.versioned_sources(*args)
            entry["licenseFiles"][1]["sha256"] = pkg_sha

            files[(repository, "licenses/COPYRIGHT.postgresql", target_sha)] = b"Tampered\n"
            with self.assertRaisesRegex(authority.verifier.TicketRejected, "VERSIONED_LICENSE_MISMATCH"):
                authority.versioned_sources(*args)

            entry["licenseFiles"] = [entry["licenseFiles"][1]]
            with self.assertRaisesRegex(authority.verifier.TicketRejected, "MISSING_VERSIONED_LICENSE"):
                authority.versioned_sources(*args)

    def test_policy_can_revoke_authority_without_issuer_changes(self):
        policy = json.loads((ROOT / "metadata/local-candidate-authority.json").read_text())
        deny = dict(policy, mode="DENY", delegationStartsAt=None, delegationEndsAt=None)
        self.assertIs(policy["publication"], False)
        with self.assertRaises(live.verifier.TicketRejected) as caught:
            live.verifier.authorize(self.ticket, self.inputs, deny, self.fleet, self.now)
        self.assertEqual(caught.exception.code, "DENY_MODE")
        self.rejected("DELEGATION_UNSET", policy=dict(deny, policyEpoch=self.ticket["policyEpoch"], revokedPolicyEpochs=[]))

    def test_even_successful_binding_cannot_authorize_under_deny(self):
        self.policy["mode"] = "DENY"  # Test key/window only; not the real DENY policy.
        self.assertIs(self.verify()["authorized"], False)
        with self.assertRaises(live.verifier.TicketRejected) as caught:
            live.verifier.authorize(self.ticket, self.inputs, self.policy, self.fleet, self.now)
        self.assertEqual(caught.exception.code, "DENY_MODE")

    def test_wrong_expected_issuer_repository(self):
        self.issuance["repository"] = "pgextwin/build"
        self.rejected("ISSUER_REPOSITORY_MISMATCH")

    def test_wrong_live_issuer_repository(self):
        self.facts["repository"]["full_name"] = "attacker/local-auth-issuer"
        self.rejected("ISSUER_REPOSITORY_MISMATCH")

    def test_current_main_sha_mismatch(self):
        self.facts["main"]["object"]["sha"] = "c" * 40
        self.rejected("ISSUER_MAIN_MISMATCH")

    def test_wrong_key_id_rejected_by_la1(self):
        self.ticket["issuerKeyId"] = "local-auth-test-1"
        self.rejected("ISSUER_MISMATCH")

    def test_matching_nonproduction_key_id_is_rejected(self):
        self.policy["issuerKeyId"] = self.ticket["issuerKeyId"] = "local-auth-test-1"
        fixtures.sign_ticket(self.ticket)
        self.rejected("PINNED_KEY_MISMATCH")

    def test_wrong_epoch_rejected_by_la1(self):
        self.ticket["policyEpoch"] += 1
        self.rejected("EPOCH_MISMATCH")

    def test_signature_checked_before_any_fetch(self):
        self.ticket["signature"] = "0" * 128
        self.rejected("BAD_SIGNATURE", facts=None, api=lambda _: self.fail("must not fetch"))

    def test_inputs_checked_by_la1(self):
        self.rejected("INPUTS_HASH_MISMATCH", inputs_bytes=b"{}")

    def test_expired_ticket_checked_by_la1(self):
        self.rejected("EXPIRED", now=live.verifier._timestamp(self.ticket["expiresAt"]))

    def test_unknown_ticket_field_checked_by_la1(self):
        self.ticket["issuerMainSha"] = self.issuance["mainSha"]
        self.rejected("UNKNOWN_FIELD")

    def test_issuance_context_is_for_exact_ticket(self):
        for field, value in (("requestId", "c" * 32), ("ticketSha256", "c" * 64)):
            with self.subTest(field=field):
                issuance = dict(self.issuance, **{field: value})
                self.rejected("ISSUANCE_TICKET_MISMATCH", issuance_policy=issuance)

    def test_missing_or_malformed_context_never_inferred_from_live(self):
        for value in (None, {}, dict(self.issuance, runId=True),
                      dict(self.issuance, mainSha="main"), dict(self.issuance, unknown=1)):
            with self.subTest(value=value):
                self.rejected("INVALID_ISSUANCE_POLICY", issuance_policy=value)

    def test_wrong_run_repository_or_id(self):
        for field in ("repository", "head_repository"):
            for key, value in (("full_name", "attacker/issuer"), ("id", 54321)):
                with self.subTest(field=field, key=key):
                    facts = copy.deepcopy(self.facts)
                    facts["run"][field][key] = value
                    self.rejected("ISSUER_RUN_REPOSITORY_MISMATCH", facts=facts)

    def test_wrong_run_id(self):
        self.facts["run"]["id"] += 1
        self.rejected("ISSUER_RUN_MISMATCH")

    def test_run_attempt_must_be_integer_one(self):
        for attempt in (2, 0, "1", True, None):
            with self.subTest(attempt=attempt):
                self.facts["run"]["run_attempt"] = attempt
                self.rejected("ISSUER_RUN_ATTEMPT_MISMATCH")

    def test_run_main_context_mismatch(self):
        for key, value in (("head_branch", "feature"), ("head_sha", "c" * 40)):
            with self.subTest(key=key):
                facts = copy.deepcopy(self.facts)
                facts["run"][key] = value
                self.rejected("ISSUER_RUN_MAIN_MISMATCH", facts=facts)

    def test_wrong_workflow_path_or_id(self):
        for section, key, value in (
                ("run", "path", ".github/workflows/other.yml"), ("run", "workflow_id", 1),
                ("workflow", "path", ".github/workflows/other.yml"), ("workflow", "id", 1)):
            with self.subTest(section=section, key=key):
                facts = copy.deepcopy(self.facts)
                facts[section][key] = value
                self.rejected("ISSUER_WORKFLOW_MISMATCH", facts=facts)
        self.issuance["workflowPath"] = ".github/workflows/other.yml"
        self.rejected("ISSUER_WORKFLOW_MISMATCH")

    def test_run_must_be_successful_main_dispatch(self):
        for key, value in (("event", "pull_request"), ("status", "in_progress"), ("conclusion", "failure")):
            with self.subTest(key=key):
                facts = copy.deepcopy(self.facts)
                facts["run"][key] = value
                self.rejected("ISSUER_RUN_NOT_SUCCESSFUL", facts=facts)

    def test_missing_or_malformed_live_facts(self):
        for section in self.facts:
            with self.subTest(section=section):
                facts = copy.deepcopy(self.facts)
                del facts[section]
                self.rejected("INVALID_LIVE_FACTS", facts=facts)
        self.rejected("INVALID_LIVE_FACTS", facts=[])

    def test_claim_ref_must_match_exact_name_commit_and_type(self):
        for key, value in (("ref", "refs/claims/" + self.ticket["requestId"] + "0"),
                           ("sha", "c" * 40), ("type", "tag")):
            with self.subTest(key=key):
                facts = copy.deepcopy(self.facts)
                target = facts["claimRef"] if key == "ref" else facts["claimRef"]["object"]
                target[key] = value
                self.rejected("CLAIM_REF_MISMATCH", facts=facts)

    def test_claim_contents_must_bind_ticket_request_and_issuer_run(self):
        for key, value in (("ticketSha256", "c" * 64), ("requestId", "c" * 32),
                           ("issuerRunId", "1"), ("issuerRunAttempt", "2"),
                           ("issuerRepository", "attacker/issuer"), ("operation", "publish")):
            with self.subTest(key=key):
                facts = copy.deepcopy(self.facts)
                facts["claimFile"] = claim_file(dict(self.claim, **{key: value}))
                self.rejected("CLAIM_BINDING_MISMATCH", facts=facts)

    def test_claim_must_be_recorded_during_ticket_lifetime(self):
        for value in ("2026-11-17T11:58:59Z", self.ticket["expiresAt"]):
            with self.subTest(recordedAt=value):
                self.facts["claimFile"] = claim_file(dict(self.claim, recordedAt=value))
                self.rejected("CLAIM_TIME_MISMATCH")

    def test_claim_file_bytes_and_metadata_are_checked(self):
        for key, value in (("content", "!bad base64"), ("sha", "c" * 40),
                           ("size", 0), ("path", "other.json"), ("encoding", "none")):
            with self.subTest(key=key):
                facts = copy.deepcopy(self.facts)
                facts["claimFile"][key] = value
                self.rejected("INVALID_CLAIM_FILE", facts=facts)

    def test_claim_json_must_be_canonical_without_duplicate_keys(self):
        canonical = live.verifier.canonical_json(self.claim)
        duplicate = canonical[:-1] + b',"operation":"candidate"}'
        for raw in (b" " + canonical, duplicate, b"null", b"{}"):
            with self.subTest(raw=raw):
                facts = copy.deepcopy(self.facts)
                facts["claimFile"].update(
                    content=base64.b64encode(raw).decode(), size=len(raw),
                    sha=hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest())
                code = "CLAIM_BINDING_MISMATCH" if raw in (b"null", b"{}") else "INVALID_CLAIM_FILE"
                self.rejected(code, facts=facts)

    def test_fetch_layer_uses_exact_fixed_repo_and_immutable_claim_locator(self):
        prefix = "repos/" + live.ISSUER_REPOSITORY
        endpoints = [prefix, prefix + "/git/ref/heads/main",
                     prefix + "/actions/runs/44054867827", prefix + "/actions/workflows/421122469",
                     prefix + "/git/ref/claims/" + self.ticket["requestId"],
                     prefix + "/contents/claim.json?ref=" + self.issuance["claimCommitSha"]]
        responses = dict(zip(endpoints, self.facts.values()))
        calls = []

        def api(endpoint):
            calls.append(endpoint)
            return copy.deepcopy(responses[endpoint])

        self.assertEqual(self.verify(facts=None, api=api)["status"], "VERIFIED_LIVE_BINDING_ONLY")
        self.assertEqual(calls, endpoints)

    def test_missing_claim_ref_fetch_fails_closed(self):
        def api(endpoint):
            if "/git/ref/claims/" in endpoint:
                raise live.verifier.TicketRejected("LIVE_FETCH_FAILED")
            return {}

        self.rejected("LIVE_FETCH_FAILED", facts=None, api=api)


class GithubGetTests(unittest.TestCase):
    def test_only_authenticated_get_and_no_debug_environment(self):
        response = SimpleNamespace(returncode=0, stdout=b'{"id":1}', stderr=b"")
        with patch.dict("os.environ", {"GH_DEBUG": "api"}), \
                patch.object(live.subprocess, "run", return_value=response) as run:
            self.assertEqual(live.github_get("repos/" + live.ISSUER_REPOSITORY), {"id": 1})
        args, kwargs = run.call_args
        self.assertEqual(args[0], ["gh", "api", "--hostname", "github.com", "--method", "GET",
                                   "repos/" + live.ISSUER_REPOSITORY])
        self.assertNotIn("GH_DEBUG", kwargs["env"])
        self.assertEqual(kwargs["timeout"], 45)

    def test_api_failures_and_malformed_responses_never_succeed(self):
        for response in (SimpleNamespace(returncode=1, stdout=b"", stderr=b"private error"),
                         SimpleNamespace(returncode=0, stdout=b"[]"),
                         SimpleNamespace(returncode=0, stdout=b"not JSON"),
                         SimpleNamespace(returncode=0, stdout=b'{"id":1,"id":2}'),
                         SimpleNamespace(returncode=0, stdout=b"\xff"),
                         SimpleNamespace(returncode=0, stdout=b"x" * (live.MAX_FACT_BYTES + 1))):
            with self.subTest(response=str(response)[:80]), \
                    patch.object(live.subprocess, "run", return_value=response), \
                    self.assertRaises(live.verifier.TicketRejected):
                live.github_get("repos/" + live.ISSUER_REPOSITORY)
        for error in (OSError(), subprocess.TimeoutExpired("gh", 45)):
            with self.subTest(error=type(error)), \
                    patch.object(live.subprocess, "run", side_effect=error), \
                    self.assertRaises(live.verifier.TicketRejected) as caught:
                live.github_get("repos/" + live.ISSUER_REPOSITORY)
            self.assertEqual(caught.exception.code, "LIVE_FETCH_FAILED")

    def test_arbitrary_urls_repos_and_matching_ref_lists_are_denied_before_subprocess(self):
        for endpoint in ("https://example.com", "repos/attacker/issuer",
                         "repos/pgextwin/local-auth-issuer/git/matching-refs/claims/abc",
                         "repos/pgextwin/local-auth-issuer/contents/claim.json?ref=main", None):
            with self.subTest(endpoint=endpoint), \
                    patch.object(live.subprocess, "run", side_effect=AssertionError("must not fetch")), \
                    self.assertRaises(live.verifier.TicketRejected) as caught:
                live.github_get(endpoint)
            self.assertEqual(caught.exception.code, "LIVE_ENDPOINT_DENIED")


class CentralCandidateBindingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixtures.TicketTests.setUpClass()

    def setUp(self):
        LiveBindingTests.setUp(self)
        self.policy["mode"] = "ENFORCE"
        self.sha = "a" * 40
        self.extension = "pg_ivm"
        self.legacy_repo = f"pgextwin/{self.extension}"
        self.manifest = f"extensions/{self.extension}/extension.json"
        self.changes = [{"filename": self.manifest, "status": "modified"}]
        self.config = {
            "name": self.extension, "postgresql": {"majors": [17, 18]},
            "upstream": {"repository": "sraoss/pg_ivm", "ref": "v1.17", "version": "1.17", "commit": "e" * 40},
            "watch": {"strategy": "releases", "prereleases": False,
                      "stableTagPattern": r"^v(?P<version>\d+\.\d+)$"},
        }
        self.registry = json.loads((ROOT / authority.MANIFEST).read_text(encoding="utf-8"))
        row = next(row for row in self.registry["entries"] if row["repository"] == self.legacy_repo)
        self.registry["entries"].append(dict(row, repository=authority.BUILD))
        self.upstream_sha = "c" * 40
        self.license_bytes = b"fixture version-specific license\n"
        self.license_mapping = {"repositoryPath": "LICENSE.txt", "upstreamPath": "LICENSE"}
        self.sources = [{"major": 17, "ref": "v1.18", "version": "1.18", "commit": self.upstream_sha,
                         "licenses": [dict(self.license_mapping, sha256=hashlib.sha256(self.license_bytes).hexdigest())]}]
        self.run_id = 100
        self.consumer_run_status = "in_progress"
        self.calls = []
        self.enterContext(patch.object(authority.candidate, "execute", return_value=self.sha))
        self.matrix = self.enterContext(patch.object(authority, "build_matrix", return_value=(
            "true", [{"major": 17, "upstreamRef": "v1.18", "upstreamVersion": "1.18",
                      "upstreamCommit": self.upstream_sha, "licenseFiles": [self.license_mapping]}])))
        self.fetch_live = self.enterContext(patch.object(authority.live, "fetch_live_facts", return_value=self.facts))

    @staticmethod
    def content(path, data):
        raw = data if isinstance(data, bytes) else json.dumps(data).encode()
        return {"path": path, "encoding": "base64", "content": base64.b64encode(raw).decode(),
                "sha": hashlib.sha1(f"blob {len(raw)}\0".encode() + raw).hexdigest()}

    def fetch(self, url):
        self.calls.append(url)
        repo = self.repository
        api = authority.API
        if "/pulls?state=all&sort=created&direction=asc&per_page=100&page=1" in url:
            # Candidate history resolution is part of prepare; keep it offline
            # by serving an empty listing through the injected fetch boundary.
            return []
        if url in (f"{api}{authority.BUILD}/branches/main", f"{api}{repo}/branches/main"):
            return {"name": "main", "protected": True, "commit": {"sha": self.sha}}
        if url == api + repo:
            return {"full_name": repo, "default_branch": "main", "id": 12345}
        if url == f"{api}{authority.BUILD}/actions/runs/{self.run_id}":
            identity = {"full_name": authority.BUILD}
            return {"id": self.run_id, "head_sha": self.sha, "head_branch": "main", "event": "schedule",
                    "path": authority.WATCH_WORKFLOW, "run_attempt": 1, "status": self.consumer_run_status,
                    "repository": identity, "head_repository": identity}
        upstream = api + self.config["upstream"]["repository"]
        if url == upstream + "/releases?per_page=100":
            return [{"tag_name": "v1.18", "draft": False, "prerelease": False}]
        if url == upstream + "/git/ref/tags/v1.18":
            return {"object": {"type": "commit", "sha": self.upstream_sha}}
        if url == f"{upstream}/contents/LICENSE?ref={self.upstream_sha}":
            return self.content("LICENSE", self.license_bytes)
        contents = {
            (authority.BUILD, authority.AUTHORITY): self.policy,
            (authority.BUILD, authority.MANIFEST): self.registry,
            (repo, self.manifest if repo == authority.BUILD else authority.EXTENSION): self.config,
            (repo, f"extensions/{self.extension}/LICENSE.txt" if repo == authority.BUILD else "LICENSE.txt"): self.license_bytes,
        }
        if repo != authority.BUILD:
            contents[(repo, authority.LEGACY_WATCH)] = {
                **self.config["watch"], "schemaVersion": 1, "repository": self.config["upstream"]["repository"]}
        for (name, path), value in contents.items():
            if url == f"{api}{name}/contents/{path}?ref={self.sha}":
                return self.content(path, value)
        self.fail(f"unexpected fetch {url}")

    def prepare(self, **kwargs):
        self.repository = authority.BUILD
        return authority.prepare(self.repository, self.sha, self.run_id, fetch=self.fetch, now=self.now,
                                 extension=self.extension, **kwargs)

    def sign(self, bindings, inputs):
        self.ticket.update(bindings, inputsSha256=hashlib.sha256(inputs).hexdigest())
        fixtures.sign_ticket(self.ticket)
        digest = hashlib.sha256(authority.verifier.canonical_json(self.ticket)).hexdigest()
        self.issuance["ticketSha256"] = self.claim["ticketSha256"] = digest
        self.facts["claimFile"] = claim_file(self.claim)

    def authorize(self, prepared, *, inputs=None, **kwargs):
        return authority.authorize(self.ticket, prepared[3] if inputs is None else inputs,
                                   self.issuance, prepared, now=self.now, **kwargs)

    def rejected(self, code, action):
        with self.assertRaises(authority.verifier.TicketRejected) as caught:
            action()
        self.assertEqual(caught.exception.code, code)

    def test_tc15_central_prepare_authorize_binds_manifest_run_and_claim(self):
        prepared = self.prepare()
        _, _, bindings, raw = prepared
        inputs = json.loads(raw)
        self.assertEqual(bindings["manifestBlob"], self.content(self.manifest, self.config)["sha"])
        self.assertEqual(inputs["sources"], self.sources)
        self.assertEqual(inputs["centralScope"], {
            "extension": self.extension, "manifestPath": self.manifest, "branch": inputs["plan"]["branch"],
            "allowedPaths": [self.manifest], "operation": "candidate", "publication": False,
        })
        self.assertFalse(any("/contents/config/" in url for url in self.calls))
        self.sign(bindings, raw)
        result = self.authorize(prepared, changes=self.changes)
        self.assertEqual(result["status"], "AUTHORIZED_CANDIDATE")
        self.assertIs(result["authorized"], True)
        self.assertIs(result["publication"], False)
        binding = result["centralBinding"]
        self.assertIs(binding["ticket"], self.ticket)
        self.assertEqual(binding["inputs_obj"], inputs)
        self.assertEqual(binding["consumer_run_id"], self.run_id)
        self.assertIs(binding["live_evidence"]["authorized"], False)
        central = result["centralEvidence"]
        self.assertEqual(central, {
            "schemaVersion": 1, "status": "AUTHORIZED_CENTRAL_CANDIDATE", "authorized": True,
            "publication": False, "operation": "candidate", "repository": authority.BUILD,
            "policy": {key: self.policy[key] for key in ("mode", "policyEpoch", "issuerKeyId")},
            "consumerRun": {"repository": authority.BUILD, "runId": self.run_id},
            "issuerRun": {"repository": self.issuance["repository"], "runId": self.issuance["runId"], "attempt": 1},
            "claim": {key: self.issuance[key] for key in ("requestId", "claimCommitSha", "ticketSha256")},
            "target": {"extension": self.extension, "branch": inputs["plan"]["branch"],
                       "scopeMode": "candidate_manifest", "paths": [self.manifest], "pathClasses": ["P1"]},
        })

    def test_tc15_deny_short_circuits_live_fact_fetch(self):
        prepared = self.prepare()
        denied = (dict(prepared[0], mode="DENY"), *prepared[1:])
        self.rejected("DENY_MODE", lambda: self.authorize(denied, inputs=b"{}"))
        self.fetch_live.assert_not_called()

    def test_tc15_central_prepare_rejects_invalid_scope_before_license_reads(self):
        self.rejected("CROSS_EXTENSION_DENIED", lambda: self.prepare(changes=[
            {"filename": "extensions/pg_bigm/extension.json", "status": "modified"}]))
        self.matrix.assert_not_called()
        for extension in (None, "", "COM1", "../pg_ivm", "../build"):
            self.rejected("INVALID_CENTRAL_EXTENSION", lambda: authority.prepare(
                authority.BUILD, self.sha, self.run_id, fetch=self.fetch, now=self.now, extension=extension))
        self.repository = "pgextwin/pg_permissions"
        self.rejected("INVALID_CENTRAL_EXTENSION", lambda: authority.prepare(
            "pgextwin/pg_permissions", self.sha, self.run_id, fetch=self.fetch, now=self.now,
            extension="pg_permissions"))

    def test_tc15_prepare_p7_precedes_invalid_consumer_run(self):
        self.consumer_run_status = "completed"
        consumer_run_url = f"{authority.API}{authority.BUILD}/actions/runs/{self.run_id}"
        self.rejected("PATH_CLASS_P7_DENIED", lambda: self.prepare(changes=[
            {"filename": "README.md", "status": "modified"}]))
        self.assertEqual(self.calls.count(consumer_run_url), 0)
        self.matrix.assert_not_called()

    def test_tc15_authorize_epoch_then_p7_precede_tampered_claim_ref(self):
        prepared = self.prepare()
        self.sign(prepared[2], prepared[3])
        changes = [{"filename": "README.md", "status": "modified"}]
        revoked = (dict(self.policy, policyEpoch=2, revokedPolicyEpochs=[1]), *prepared[1:])
        with patch.dict(self.facts["claimRef"]["object"], {"sha": "f" * 40}):
            self.rejected("PATH_CLASS_P7_DENIED", lambda: self.authorize(prepared, changes=changes))
            self.rejected("EPOCH_REVOKED", lambda: self.authorize(revoked, changes=changes))
        self.fetch_live.assert_not_called()

    def test_tc15_authorize_missing_prepared_plan_rejects_before_live_fetch(self):
        prepared = self.prepare()
        inputs = json.loads(prepared[3])
        del inputs["plan"]
        raw = authority.verifier.canonical_json(inputs)
        self.sign(prepared[2], raw)
        self.rejected("RUN_CLAIM_CHANGE_BINDING_MISMATCH", lambda: self.authorize((*prepared[:3], raw)))
        self.fetch_live.assert_not_called()

    def test_tc15_bad_epoch_claim_ref_or_issuer_run_is_rejected(self):
        prepared = self.prepare()
        self.sign(prepared[2], prepared[3])
        self.rejected("EPOCH_MISMATCH", lambda: self.authorize((dict(self.policy, policyEpoch=2), *prepared[1:])))
        self.rejected("EPOCH_REVOKED", lambda: self.authorize(
            (dict(self.policy, policyEpoch=2, revokedPolicyEpochs=[1]), *prepared[1:])))
        self.fetch_live.assert_not_called()
        with patch.dict(self.facts["claimRef"]["object"], {"sha": "f" * 40}):
            self.rejected("CLAIM_REF_MISMATCH", lambda: self.authorize(prepared))
        with patch.dict(self.facts["run"], {"id": self.issuance["runId"] + 1}):
            self.rejected("ISSUER_RUN_MISMATCH", lambda: self.authorize(prepared))

    def test_tc15_signed_scope_inputs_and_actual_changes_must_agree(self):
        prepared = self.prepare()
        bindings, raw = prepared[2:]
        self.sign(bindings, raw)
        for code, changes in (
            ("CROSS_EXTENSION_DENIED", [{"filename": "extensions/pg_bigm/extension.json", "status": "modified"}]),
            ("PATH_CLASS_P7_DENIED", [{"filename": "README.md", "status": "modified"}]),
            ("CANDIDATE_CHANGE_DENIED", [{"filename": self.manifest, "status": "renamed",
                                         "previous_filename": f"extensions/{self.extension}/old.json"}]),
        ):
            with self.subTest(code=code):
                self.rejected(code, lambda: self.authorize(prepared, changes=changes))

        for field, value in (("extension", "pg_bigm"), ("branch", "auto-candidate/" + "a" * 20),
                             ("allowedPaths", [self.manifest, "README.md"]), ("publication", 0)):
            with self.subTest(field=field):
                inputs = json.loads(raw)
                inputs["centralScope"][field] = value
                modified = authority.verifier.canonical_json(inputs)
                self.rejected("INPUTS_HASH_MISMATCH", lambda: self.authorize(prepared, inputs=modified))
                self.sign(bindings, modified)
                self.rejected("CANDIDATE_BINDING_MISMATCH", lambda: self.authorize(prepared, inputs=modified))
                self.rejected("RUN_CLAIM_CHANGE_BINDING_MISMATCH",
                              lambda: self.authorize((*prepared[:3], modified)))
                self.sign(bindings, raw)

        inputs = dict(json.loads(raw), consumerRunId=self.run_id + 1)
        modified = authority.verifier.canonical_json(inputs)
        self.sign(bindings, modified)
        self.rejected("CANDIDATE_BINDING_MISMATCH", lambda: self.authorize(prepared, inputs=modified))

    def test_tc15_legacy_extensionless_prepare_preserves_canonical_contract(self):
        self.repository = self.legacy_repo
        prepared = authority.prepare(self.repository, self.sha, self.run_id, fetch=self.fetch, now=self.now)
        _, _, bindings, raw = prepared
        plan = authority.candidate.plan(self.config, None, {"schemaVersion": 1, "enabled": True,
                                        "releasePolicy": "manual-only", "workflow": "windows.yml"}, fetch=self.fetch)
        expected_inputs = {"operation": "candidate", "consumerRunId": self.run_id, "repository": self.repository,
                           "plan": {key: value for key, value in plan.items() if key != "detectedAt"},
                           "sources": self.sources}
        canonical = authority.verifier.canonical_json
        self.assertEqual(raw, canonical(expected_inputs))
        self.assertEqual(bindings, {
            "operation": "candidate", "repository": self.repository, "repositoryId": 12345,
            "targetMainSha": self.sha, "policySha": self.sha, "centralMainSha": self.sha, "verifierSha": self.sha,
            "manifestBlob": self.content(authority.MANIFEST, self.registry)["sha"],
            "upstreamSourcesSha256": hashlib.sha256(canonical(self.sources)).hexdigest(),
            "issuerKeyId": self.policy["issuerKeyId"], "policyEpoch": self.policy["policyEpoch"],
        })
        self.sign(bindings, raw)
        result = self.authorize(prepared)
        self.assertNotIn("centralEvidence", result)
        self.assertNotIn("centralBinding", result)
        self.assertEqual(result["status"], "AUTHORIZED_CANDIDATE")


    def test_path_b_prepare_initial_positive_for_pilots_and_negatives(self):
        from datetime import datetime, timedelta, timezone
        sha = "a" * 40
        now = datetime(2026, 12, 7, 12, 5, 0, tzinfo=timezone.utc)
        comment_id = 777888
        base_api = authority.API + authority.BUILD
        policy = json.loads((ROOT / "metadata/local-candidate-authority.json").read_text(encoding="utf-8"))
        registry_raw = (ROOT / authority.MANIFEST).read_bytes()
        registry_blob = hashlib.sha1(f"blob {len(registry_raw)}\0".encode() + registry_raw).hexdigest()
        policy_raw = (ROOT / authority.AUTHORITY).read_bytes()
        policy_blob = hashlib.sha1(f"blob {len(policy_raw)}\0".encode() + policy_raw).hexdigest()

        def b64_file(path, raw):
            blob = hashlib.sha1(f"blob {len(raw)}\0".encode() + raw).hexdigest()
            return {"path": path, "encoding": "base64", "size": len(raw), "sha": blob,
                    "content": base64.b64encode(raw).decode()}

        for ext, matrix_entries in (
            ("pg_permissions", [
                {"major": 15, "upstreamCommit": "1" * 40, "upstreamRef": "REL_1_6", "upstreamVersion": "1.6",
                 "licenseFiles": [{"repositoryPath": "licenses/LICENSE", "upstreamPath": "LICENSE"}]},
                {"major": 19, "upstreamCommit": "1" * 40, "upstreamRef": "REL_1_6", "upstreamVersion": "1.6",
                 "licenseFiles": [{"repositoryPath": "licenses/LICENSE", "upstreamPath": "LICENSE"}]},
            ]),
            ("pg_bigm", [
                {"major": 17, "upstreamCommit": "2" * 40, "upstreamRef": "v1.2-20240606", "upstreamVersion": "1.2",
                 "licenseFiles": [{"repositoryPath": "licenses/COPYRIGHT", "upstreamPath": "COPYRIGHT"}]},
            ]),
            ("pgaudit", [
                {"major": 15, "upstreamCommit": "3" * 40, "upstreamRef": "1.7.0", "upstreamVersion": "1.7.0",
                 "licenseFiles": [{"repositoryPath": "licenses/LICENSE", "upstreamPath": "LICENSE"}]},
                {"major": 19, "upstreamCommit": "4" * 40, "upstreamRef": "19.0", "upstreamVersion": "19.0",
                 "licenseFiles": [{"repositoryPath": "licenses/LICENSE", "upstreamPath": "LICENSE"}]},
            ]),
        ):
            with self.subTest(extension=ext):
                upstream_repo = f"upstream/{ext}"
                lic_bytes = f"License for {ext}\n".encode()
                registry_doc = json.loads(registry_raw.decode("utf-8"))
                fleet_strategy = next(
                    row["strategy"] for row in registry_doc["entries"]
                    if row["repository"] == f"pgextwin/{ext}"
                )
                ext_doc = {
                    "schemaVersion": 1, "name": ext,
                    "upstream": {"repository": upstream_repo},
                    "license": {"verifyAgainstUpstream": True},
                    "watch": {
                        "strategy": fleet_strategy,
                        "prereleases": False,
                    },
                }
                ext_raw = json.dumps(ext_doc).encode()
                ext_blob = hashlib.sha1(f"blob {len(ext_raw)}\0".encode() + ext_raw).hexdigest()
                state = {
                    "registry_raw": registry_raw,
                    "tags": [],
                    "issue": {"number": 311, "state": "open"},
                    "comment": {
                        "id": comment_id,
                        "issue_url": f"{base_api}/issues/311",
                        "user": {"login": "ShutenOishi", "id": 27071164, "type": "User"},
                        "created_at": "2026-12-07T12:00:00Z",
                        "updated_at": "2026-12-07T12:00:00Z",
                        "body": f"/pgextwin authorize-initial ext={ext} sha={sha}",
                    },
                    "main_sha": sha,
                }

                def fetch(url):
                    if url == base_api + "/branches/main":
                        return {"name": "main", "protected": True, "commit": {"sha": state["main_sha"]}}
                    if url == base_api:
                        return {"full_name": authority.BUILD, "default_branch": "main", "id": 999}
                    if url == f"{base_api}/contents/{authority.AUTHORITY}?ref={sha}":
                        return {"path": authority.AUTHORITY, "encoding": "base64", "sha": policy_blob,
                                "content": base64.b64encode(policy_raw).decode()}
                    if url == f"{base_api}/contents/{authority.MANIFEST}?ref={sha}":
                        cur_raw = state["registry_raw"]
                        cur_blob = hashlib.sha1(f"blob {len(cur_raw)}\0".encode() + cur_raw).hexdigest()
                        return {"path": authority.MANIFEST, "encoding": "base64", "sha": cur_blob,
                                "content": base64.b64encode(cur_raw).decode()}
                    if url == f"{base_api}/git/matching-refs/tags/{ext}/":
                        return state["tags"]
                    if url == f"{base_api}/issues/311":
                        return state["issue"]
                    if url == f"{base_api}/issues/comments/{comment_id}":
                        return state["comment"]
                    if url == f"{base_api}/contents/extensions/{ext}/extension.json?ref={sha}":
                        return {"path": f"extensions/{ext}/extension.json", "encoding": "base64",
                                "sha": ext_blob, "content": base64.b64encode(ext_raw).decode()}
                    if url.startswith(f"{authority.API}{upstream_repo}/contents/"):
                        rel = url.removeprefix(f"{authority.API}{upstream_repo}/contents/").split("?", 1)[0]
                        return b64_file(rel, lic_bytes)
                    if url.startswith(f"{base_api}/contents/extensions/{ext}/licenses/"):
                        rel = url.removeprefix(f"{base_api}/contents/").split("?", 1)[0]
                        return b64_file(rel, lic_bytes)
                    raise AssertionError(f"unexpected URL: {url}")

                with patch.object(authority.candidate, "execute", return_value=sha),                         patch.object(authority, "build_matrix", return_value=("true", matrix_entries)):
                    pol, repos, bindings, raw_inputs, anchor_record = authority.prepare_initial(
                        authority.BUILD, sha, comment_id, fetch=fetch, now=now, extension=ext)
                self.assertEqual(pol["policyEpoch"], 3)
                self.assertEqual(len(repos), 52)
                self.assertEqual(bindings["repository"], authority.BUILD)
                self.assertEqual(bindings["manifestBlob"], ext_blob)
                self.assertEqual(bindings["targetMainSha"], sha)
                inputs_obj = json.loads(raw_inputs)
                self.assertEqual(inputs_obj["issuanceMode"], "initial-central")
                self.assertEqual(inputs_obj["extension"], ext)
                self.assertEqual(inputs_obj["targetMainSha"], sha)
                self.assertEqual(inputs_obj["initialAnchor"]["commentId"], comment_id)
                self.assertEqual(len(inputs_obj["sources"]), len(matrix_entries))
                self.assertEqual(anchor_record["ownerCommentId"], comment_id)
                self.assertEqual(anchor_record["extension"], ext)
                self.assertEqual(anchor_record["targetMainSha"], sha)

                if ext == "pg_permissions":
                    # Negative checks for Path B
                    with patch.object(authority.candidate, "execute", return_value=sha),                             patch.object(authority, "build_matrix", return_value=("true", matrix_entries)):
                        # Non-central repository refused
                        with self.assertRaisesRegex(authority.verifier.TicketRejected, "CENTRAL_REPOSITORY_MISMATCH"):
                            authority.prepare_initial("pgextwin/pg_permissions", sha, comment_id,
                                                      fetch=fetch, now=now, extension=ext)
                        # Unregistered extension refused
                        with self.assertRaisesRegex(authority.verifier.TicketRejected, "EXTENSION_NOT_REGISTERED"):
                            authority.prepare_initial(authority.BUILD, sha, comment_id,
                                                      fetch=fetch, now=now, extension="unknown_ext")
                        # Existing central release tag refused
                        state["tags"] = [{"ref": "refs/tags/pg_permissions/v1.6-windows.1"}]
                        with self.assertRaisesRegex(authority.verifier.TicketRejected, "INITIAL_RELEASE_ALREADY_EXISTS"):
                            authority.prepare_initial(authority.BUILD, sha, comment_id,
                                                      fetch=fetch, now=now, extension=ext)
                        state["tags"] = []
                        # Stale comment (> 15 min) refused
                        with self.assertRaisesRegex(authority.verifier.TicketRejected, "INITIAL_ANCHOR_STALE"):
                            authority.prepare_initial(authority.BUILD, sha, comment_id, fetch=fetch,
                                                      now=now + timedelta(minutes=11), extension=ext)
                        # Edited comment refused
                        state["comment"]["updated_at"] = "2026-12-07T12:00:05Z"
                        with self.assertRaisesRegex(authority.verifier.TicketRejected, "INITIAL_ANCHOR_EDITED"):
                            authority.prepare_initial(authority.BUILD, sha, comment_id,
                                                      fetch=fetch, now=now, extension=ext)
                        state["comment"]["updated_at"] = "2026-12-07T12:00:00Z"
                        # Non-owner actor refused
                        state["comment"]["user"]["login"] = "someone_else"
                        with self.assertRaisesRegex(authority.verifier.TicketRejected, "INITIAL_ANCHOR_UNAUTHORIZED"):
                            authority.prepare_initial(authority.BUILD, sha, comment_id,
                                                      fetch=fetch, now=now, extension=ext)
                        state["comment"]["user"]["login"] = "ShutenOishi"
                        # Wrong command refused
                        state["comment"]["body"] = f"/pgextwin authorize-initial ext=pg_bigm sha={sha}"
                        with self.assertRaisesRegex(authority.verifier.TicketRejected, "INVALID_INITIAL_ANCHOR"):
                            authority.prepare_initial(authority.BUILD, sha, comment_id,
                                                      fetch=fetch, now=now, extension=ext)
                        state["comment"]["body"] = f"/pgextwin authorize-initial ext={ext} sha={sha}"
                        # Closed issue refused
                        state["issue"]["state"] = "closed"
                        with self.assertRaisesRegex(authority.verifier.TicketRejected, "INVALID_INITIAL_ANCHOR"):
                            authority.prepare_initial(authority.BUILD, sha, comment_id,
                                                      fetch=fetch, now=now, extension=ext)
                        state["issue"]["state"] = "open"
                        # Fleet mode != "BUILD" (OFF / WATCH) refused fail-closed via fleet.decide()
                        for disabled_mode in ("OFF", "WATCH"):
                            mod_registry = json.loads(registry_raw.decode("utf-8"))
                            for row in mod_registry["entries"]:
                                if row["repository"] == f"pgextwin/{ext}":
                                    row["mode"] = disabled_mode
                                    row["candidateEnabled"] = False
                            state["registry_raw"] = json.dumps(mod_registry).encode("utf-8")
                            with self.subTest(fleet_mode=disabled_mode), self.assertRaisesRegex(
                                authority.verifier.TicketRejected, "CANDIDATE_DISABLED"
                            ):
                                authority.prepare_initial(authority.BUILD, sha, comment_id,
                                                          fetch=fetch, now=now, extension=ext)
                        # Fleet mode == "BUILD" with candidateEnabled == False refused fail-closed
                        mod_registry = json.loads(registry_raw.decode("utf-8"))
                        for row in mod_registry["entries"]:
                            if row["repository"] == f"pgextwin/{ext}":
                                row["mode"] = "BUILD"
                                row["candidateEnabled"] = False
                        state["registry_raw"] = json.dumps(mod_registry).encode("utf-8")
                        with self.assertRaises(authority.candidate.WatchError):
                            authority.prepare_initial(authority.BUILD, sha, comment_id,
                                                      fetch=fetch, now=now, extension=ext)
                        state["registry_raw"] = registry_raw

    def test_live_github_get_allows_initial_anchor_readonly_endpoints(self):
        prefix = "repos/" + live.ISSUER_REPOSITORY
        ok_resp = subprocess.CompletedProcess(["gh"], 0, b"{}", b"")
        for endpoint in (
            f"{prefix}/git/ref/initial-anchors/123456",
            f"{prefix}/git/ref/merged-candidate-anchors/123456",
            f"{prefix}/contents/anchor.json?ref={'a' * 40}",
        ):
            with self.subTest(endpoint=endpoint), patch.object(live.subprocess, "run", return_value=ok_resp):
                self.assertEqual(live.github_get(endpoint), {})
        for bad in (
            f"{prefix}/git/ref/initial-anchors/0",
            f"{prefix}/git/ref/initial-anchors/abc",
            f"{prefix}/git/ref/merged-candidate-anchors/0",
            f"{prefix}/git/ref/merged-candidate-anchors/abc",
            f"{prefix}/contents/anchor.json?ref=main",
            f"{prefix}/contents/other.json?ref={'a' * 40}",
        ):
            with self.subTest(bad=bad), self.assertRaises(live.verifier.TicketRejected) as caught:
                live.github_get(bad)
            self.assertEqual(caught.exception.code, "LIVE_ENDPOINT_DENIED")

    def test_path_a_v2_prepare_merged_candidate_positive_and_negatives(self):
        from datetime import datetime, timedelta, timezone
        fco = authority.fleet_candidate_origin
        ext = "plpgsql_check"
        upstream_repo = "okbob/plpgsql_check"
        upstream_commit = "e4ac8784f36d9a5730dc014d75e222130c3e2441"
        h0_sha = "1" * 40
        origin_head_sha = "2" * 40
        pr_head_sha = "3" * 40
        merge_commit_sha = "4" * 40
        h1_sha = "5" * 40
        pred_pr_num = 852
        pr_num = 868
        comment_id = 777999
        run_id = 47443787594
        decision_art_id = 15897783484
        origin_art_id = 15899087209
        now = datetime(2026, 12, 7, 12, 5, 0, tzinfo=timezone.utc)
        base_api = authority.API + authority.BUILD
        policy_raw = (ROOT / authority.AUTHORITY).read_bytes()
        policy_blob = hashlib.sha1(f"blob {len(policy_raw)}\0".encode() + policy_raw).hexdigest()
        registry_raw = (ROOT / authority.MANIFEST).read_bytes()
        lic_bytes = b"MIT License\n"
        registry_doc = json.loads(registry_raw.decode("utf-8"))
        fleet_strategy = next(
            row["strategy"] for row in registry_doc["entries"]
            if row["repository"] == f"pgextwin/{ext}"
        )
        ext_doc = {
            "schemaVersion": 1,
            "name": ext,
            "postgresql": {"majors": [15, 19]},
            "upstream": {
                "repository": upstream_repo,
                "ref": "v2.11.3",
                "version": "2.11.3",
                "commit": upstream_commit,
            },
            "license": {"verifyAgainstUpstream": True},
            "watch": {"strategy": fleet_strategy, "prereleases": False},
        }
        ext_raw = json.dumps(ext_doc).encode("utf-8")
        ext_blob = hashlib.sha1(f"blob {len(ext_raw)}\0".encode() + ext_raw).hexdigest()
        matrix_entries = [
            {"major": 15, "upstreamCommit": upstream_commit, "upstreamRef": "v2.11.3",
             "upstreamVersion": "2.11.3",
             "licenseFiles": [{"repositoryPath": "licenses/LICENSE", "upstreamPath": "LICENSE"}]},
            {"major": 19, "upstreamCommit": upstream_commit, "upstreamRef": "v2.11.3",
             "upstreamVersion": "2.11.3",
             "licenseFiles": [{"repositoryPath": "licenses/LICENSE", "upstreamPath": "LICENSE"}]},
        ]
        updates = [{
            "major": None, "oldRef": "v2.11.1", "oldVersion": "2.11.1",
            "ref": "v2.11.3", "version": "2.11.3", "commit": upstream_commit,
            "notes": f"https://github.com/{upstream_repo}/releases/tag/v2.11.3",
            "pinOnly": False, "initialOnly": False,
        }]
        root_cid = fco._root_candidate_id({"repository": upstream_repo, "updates": updates})
        regen_cid = fco._regenerated_candidate_id(root_cid, pred_pr_num)

        def b64_file(path, raw):
            blob = hashlib.sha1(f"blob {len(raw)}\0".encode() + raw).hexdigest()
            return {"path": path, "encoding": "base64", "size": len(raw), "sha": blob,
                    "content": base64.b64encode(raw).decode()}

        def make_state(*, with_followup=True, with_regen=True):
            cid = regen_cid if with_regen else root_cid
            branch = f"auto-candidate/{ext}/{cid}"
            pred_record = {
                "schemaVersion": 1, "repository": authority.BUILD,
                "repositoryId": fco.APP["buildRepositoryId"],
                "appId": fco.APP["appId"], "botUserId": fco.APP["botUserId"],
                "runId": run_id - 10, "runAttempt": 1, "runSha": h0_sha,
                "decisionArtifactId": decision_art_id - 10,
                "baseSha": h0_sha, "headSha": "9" * 40, "manifestBlob": ext_blob,
                "decision": {
                    "schemaVersion": 1, "extension": ext, "repository": upstream_repo,
                    "detectedAt": "2026-12-04T07:06:45Z", "releasePolicy": "manual-only",
                    "status": "candidate", "updates": updates,
                    "candidateId": root_cid, "branch": f"auto-candidate/{ext}/{root_cid}",
                },
            }
            record = {
                "schemaVersion": 1, "repository": authority.BUILD,
                "repositoryId": fco.APP["buildRepositoryId"],
                "appId": fco.APP["appId"], "botUserId": fco.APP["botUserId"],
                "runId": run_id, "runAttempt": 1, "runSha": h0_sha,
                "decisionArtifactId": decision_art_id,
                "baseSha": h0_sha, "headSha": origin_head_sha, "manifestBlob": ext_blob,
                "decision": {
                    "schemaVersion": 1, "extension": ext, "repository": upstream_repo,
                    "detectedAt": "2026-12-04T23:06:32Z", "releasePolicy": "manual-only",
                    "status": "candidate", "updates": updates,
                    "candidateId": cid, "branch": branch,
                },
            }
            if with_regen:
                record["regeneration"] = {
                    "predecessorCandidateId": root_cid,
                    "predecessorPrNumber": pred_pr_num,
                }
            origin_art_name = fco.artifact_name(authority.BUILD, record, pr_num)
            cur_pr_head = pr_head_sha if with_followup else origin_head_sha
            owner_user = {"login": "ShutenOishi", "id": 27071164, "type": "User"}
            bot_user = {"login": fco.BOT, "id": fco.APP["botUserId"], "type": "Bot"}
            build_repo = {"id": fco.APP["buildRepositoryId"], "full_name": authority.BUILD}
            pr_body = f"<!-- pgextwin-candidate:v1:{cid} -->\n{fco.marker(record)}\n"
            pred_body = f"<!-- pgextwin-candidate:v1:{root_cid} -->\n{fco.marker(pred_record)}\n"
            files = [{"filename": f"extensions/{ext}/extension.json", "status": "modified", "sha": ext_blob}]
            if with_followup:
                files.append({"filename": f"extensions/{ext}/adapter.ps1", "status": "modified", "sha": "7" * 40})
                files.append({"filename": "tests/test_plpgsql_check_adapter_exports.py", "status": "added", "sha": "8" * 40})
            root_tree_sha = "a1" * 20
            exts_tree_sha = "a2" * 20
            ext_tree_sha = "a3" * 20
            scripts_tree_sha = "a4" * 20
            msvc_blob_sha = "a5" * 20
            pgrx_blob_sha = "a6" * 20
            resolve_matrix_blob_sha = "a7" * 20
            metadata_tree_sha = "a8" * 20
            pg_json_blob_sha = "a9" * 20
            gitattributes_blob_sha = "aa" * 20
            signed_ver = {"verified": True, "reason": "valid"}
            commits = [{"sha": origin_head_sha, "author": bot_user}]
            pr_comments = []
            if with_followup:
                commits.append({
                    "sha": pr_head_sha,
                    "author": dict(owner_user),
                    "committer": dict(owner_user),
                    "commit": {"verification": dict(signed_ver)},
                })
                pr_comments.append({
                    "id": 990000,
                    "issue_url": f"{base_api}/issues/{pr_num}",
                    "user": dict(owner_user),
                    "performed_via_github_app": None,
                    "created_at": "2026-12-06T00:05:00Z",
                    "updated_at": "2026-12-06T00:05:00Z",
                    "body": fco.followup_attestation_command(ext, pr_num, pr_head_sha, ext_tree_sha),
                })
            return {
                "root_tree_sha": root_tree_sha,
                "exts_tree_sha": exts_tree_sha,
                "ext_tree_sha": ext_tree_sha,
                "scripts_tree_sha": scripts_tree_sha,
                "msvc_blob_sha": msvc_blob_sha,
                "pgrx_blob_sha": pgrx_blob_sha,
                "resolve_matrix_blob_sha": resolve_matrix_blob_sha,
                "metadata_tree_sha": metadata_tree_sha,
                "pg_json_blob_sha": pg_json_blob_sha,
                "gitattributes_blob_sha": gitattributes_blob_sha,
                "pr_comments": pr_comments,
                "commits_by_sha": {
                    pr_head_sha: {"sha": pr_head_sha, "commit": {"tree": {"sha": root_tree_sha}}},
                    h1_sha: {"sha": h1_sha, "commit": {"tree": {"sha": root_tree_sha}}},
                },
                "trees_by_sha": {
                    root_tree_sha: {
                        "sha": root_tree_sha, "truncated": False,
                        "tree": [
                            {"path": ".gitattributes", "mode": "100644", "type": "blob", "sha": gitattributes_blob_sha},
                            {"path": "extensions", "mode": "040000", "type": "tree", "sha": exts_tree_sha},
                            {"path": "metadata", "mode": "040000", "type": "tree", "sha": metadata_tree_sha},
                            {"path": "scripts", "mode": "040000", "type": "tree", "sha": scripts_tree_sha},
                        ],
                    },
                    exts_tree_sha: {
                        "sha": exts_tree_sha, "truncated": False,
                        "tree": [{"path": ext, "mode": "040000", "type": "tree", "sha": ext_tree_sha}],
                    },
                    metadata_tree_sha: {
                        "sha": metadata_tree_sha, "truncated": False,
                        "tree": [{"path": "postgresql.json", "mode": "100644", "type": "blob", "sha": pg_json_blob_sha}],
                    },
                    scripts_tree_sha: {
                        "sha": scripts_tree_sha, "truncated": False,
                        "tree": [
                            {"path": "central-signing-auth.py", "mode": "100644", "type": "blob", "sha": "3e" * 20},
                            {"path": "msvc-direct-build.ps1", "mode": "100644", "type": "blob", "sha": msvc_blob_sha},
                            {"path": "pgrx-build.ps1", "mode": "100644", "type": "blob", "sha": pgrx_blob_sha},
                            {"path": "resolve-matrix.ps1", "mode": "100644", "type": "blob", "sha": resolve_matrix_blob_sha},
                        ],
                    },
                },
                "cid": cid, "branch": branch, "record": record,
                "origin_art_name": origin_art_name, "pr_head": cur_pr_head,
                "main_sha": h1_sha, "tags": [],
                "lic_upstream": lic_bytes, "lic_repo": lic_bytes,
                "issue": {"number": 311, "state": "open"},
                "comment": {
                    "id": comment_id, "issue_url": f"{base_api}/issues/311",
                    "user": dict(owner_user),
                    "created_at": "2026-12-07T12:00:00Z", "updated_at": "2026-12-07T12:00:00Z",
                    "body": f"/pgextwin authorize-merged-candidate ext={ext} pr={pr_num} sha={h1_sha}",
                },
                "pred_pr": {
                    "number": pred_pr_num, "state": "closed", "merged": False,
                    "user": dict(bot_user), "body": pred_body,
                    "head": {"ref": f"auto-candidate/{ext}/{root_cid}", "sha": "9" * 40, "repo": dict(build_repo)},
                    "base": {"ref": "main", "sha": h0_sha, "repo": dict(build_repo)},
                },
                "pr": {
                    "number": pr_num, "state": "closed", "merged": True,
                    "merged_at": "2026-12-06T00:06:48Z", "merge_commit_sha": merge_commit_sha,
                    "created_at": "2026-12-04T23:08:10Z",
                    "user": dict(bot_user), "merged_by": dict(owner_user),
                    "performed_via_github_app": {"id": fco.APP["appId"]},
                    "body": pr_body,
                    "head": {"ref": branch, "sha": cur_pr_head, "repo": dict(build_repo)},
                    "base": {"ref": "main", "sha": h0_sha, "repo": dict(build_repo)},
                },
                "run": {
                    "id": run_id, "event": "schedule", "path": fco.WATCH,
                    "head_branch": "main", "head_sha": h0_sha, "run_attempt": 1,
                    "status": "completed", "conclusion": "success",
                    "created_at": "2026-12-04T23:05:11Z",
                    "repository": dict(build_repo), "head_repository": dict(build_repo),
                },
                "jobs": {"total_count": 2, "jobs": [
                    {"name": "readonly-fleet", "run_id": run_id, "run_attempt": 1, "head_sha": h0_sha,
                     "status": "completed", "conclusion": "success", "completed_at": "2026-12-04T23:05:51Z"},
                    {"name": f"propose / Bind fleet candidate {ext}", "run_id": run_id, "run_attempt": 1,
                     "head_sha": h0_sha, "status": "completed", "conclusion": "success",
                     "started_at": "2026-12-04T23:06:21Z", "completed_at": "2026-12-04T23:08:18Z",
                     "steps": [{"name": fco.UPLOAD_STEP, "status": "completed", "conclusion": "success",
                                "started_at": "2026-12-04T23:08:12Z", "completed_at": "2026-12-04T23:08:13Z"}]},
                ]},
                "artifacts": {"total_count": 2, "artifacts": [
                    {"id": decision_art_id, "name": f"candidate-decision-{ext}", "expired": False,
                     "digest": "sha256:" + "c" * 64, "size_in_bytes": 485,
                     "created_at": "2026-12-04T23:06:14Z",
                     "workflow_run": {"id": run_id, "repository_id": fco.APP["buildRepositoryId"],
                                      "head_repository_id": fco.APP["buildRepositoryId"],
                                      "head_branch": "main", "head_sha": h0_sha}},
                    {"id": origin_art_id, "name": origin_art_name, "expired": False,
                     "digest": "sha256:" + "d" * 64, "size_in_bytes": 741,
                     "created_at": "2026-12-04T23:08:13Z",
                     "workflow_run": {"id": run_id, "repository_id": fco.APP["buildRepositoryId"],
                                      "head_repository_id": fco.APP["buildRepositoryId"],
                                      "head_branch": "main", "head_sha": h0_sha}},
                ]},
                "origin_commit": {
                    "sha": origin_head_sha, "parents": [{"sha": h0_sha}],
                    "commit": {"tree": {"sha": root_tree_sha}},
                    "files": [{"filename": f"extensions/{ext}/extension.json", "status": "modified", "sha": ext_blob}],
                },
                "merge_commit": {
                    "sha": merge_commit_sha, "parents": [{"sha": "6" * 40}, {"sha": cur_pr_head}],
                    "commit": {"tree": {"sha": root_tree_sha}},
                },
                "pr_commits": commits,
                "pr_files": files,
                "manifest_by_ref": {
                    h1_sha: ext_raw, origin_head_sha: ext_raw,
                    cur_pr_head: ext_raw, merge_commit_sha: ext_raw,
                },
            }

        def make_fetch(state):
            def fetch(url):
                if url == base_api + "/branches/main":
                    return {"name": "main", "protected": True, "commit": {"sha": state["main_sha"]}}
                if url == base_api:
                    return {"full_name": authority.BUILD, "default_branch": "main",
                            "id": fco.APP["buildRepositoryId"]}
                if url == f"{base_api}/contents/{authority.AUTHORITY}?ref={h1_sha}":
                    return {"path": authority.AUTHORITY, "encoding": "base64", "sha": policy_blob,
                            "content": base64.b64encode(policy_raw).decode()}
                if url == f"{base_api}/contents/{authority.MANIFEST}?ref={h1_sha}":
                    return b64_file(authority.MANIFEST, registry_raw)
                if url == f"{base_api}/git/matching-refs/tags/{ext}/v2.11.3-":
                    return state["tags"]
                if url == f"{base_api}/issues/311":
                    return state["issue"]
                if url == f"{base_api}/issues/comments/{comment_id}":
                    return state["comment"]
                if url == f"{base_api}/pulls/{pr_num}":
                    return state["pr"]
                if url == f"{base_api}/pulls/{pred_pr_num}":
                    return state["pred_pr"]
                if url == f"{base_api}/pulls/{pr_num}/commits?per_page=100":
                    return state["pr_commits"]
                if url == f"{base_api}/pulls/{pr_num}/files?per_page=100":
                    return state["pr_files"]
                if url == f"{base_api}/actions/runs/{run_id}":
                    return state["run"]
                if url == f"{base_api}/actions/runs/{run_id}/attempts/1/jobs?per_page=100":
                    return state["jobs"]
                if url == f"{base_api}/actions/runs/{run_id}/artifacts?per_page=100":
                    return state["artifacts"]
                if url == f"{base_api}/commits/{origin_head_sha}":
                    return state["origin_commit"]
                if url == f"{base_api}/commits/{merge_commit_sha}":
                    return state["merge_commit"]
                if url.startswith(f"{base_api}/commits/"):
                    csha = url.removeprefix(f"{base_api}/commits/")
                    if csha in state["commits_by_sha"]:
                        return state["commits_by_sha"][csha]
                if url.startswith(f"{base_api}/git/trees/"):
                    tsha = url.removeprefix(f"{base_api}/git/trees/")
                    if tsha in state["trees_by_sha"]:
                        return state["trees_by_sha"][tsha]
                if url == f"{base_api}/issues/{pr_num}/comments?per_page=100":
                    return state["pr_comments"]
                if url.startswith(f"{base_api}/compare/"):
                    left, right = url.removeprefix(f"{base_api}/compare/").split("...", 1)
                    return {"status": "ahead", "merge_base_commit": {"sha": left}}
                if url.startswith(f"{base_api}/contents/extensions/{ext}/extension.json?ref="):
                    ref = url.split("?ref=", 1)[1]
                    return b64_file(f"extensions/{ext}/extension.json", state["manifest_by_ref"][ref])
                if url.startswith(f"{authority.API}{upstream_repo}/contents/"):
                    rel = url.removeprefix(f"{authority.API}{upstream_repo}/contents/").split("?", 1)[0]
                    return b64_file(rel, state["lic_upstream"])
                if url.startswith(f"{base_api}/contents/extensions/{ext}/licenses/"):
                    rel = url.removeprefix(f"{base_api}/contents/").split("?", 1)[0]
                    return b64_file(rel, state["lic_repo"])
                raise AssertionError(f"unexpected URL: {url}")
            return fetch

        # Positive cases: both clean bot PR and owner-followup + regenerated PR (like #868)
        for label, followup, regen in (
            ("clean_bot_pr", False, False),
            ("owner_followup_regenerated_pr", True, True),
        ):
            with self.subTest(case=label):
                state = make_state(with_followup=followup, with_regen=regen)
                with patch.object(authority.candidate, "execute", return_value=h1_sha), \
                        patch.object(authority, "build_matrix", return_value=("true", matrix_entries)):
                    pol, repos, bindings, raw_inputs, anchor_record = authority.prepare_merged_candidate(
                        authority.BUILD, h1_sha, comment_id, pr_num,
                        fetch=make_fetch(state), now=now, extension=ext)
                self.assertEqual(pol["policyEpoch"], 3)
                self.assertEqual(bindings["manifestBlob"], ext_blob)
                inputs_obj = json.loads(raw_inputs)
                self.assertEqual(inputs_obj["issuanceMode"], "merged-candidate")
                self.assertEqual(inputs_obj["mergedAnchor"]["commentId"], comment_id)
                self.assertEqual(inputs_obj["mergedCandidate"]["pullRequestNumber"], pr_num)
                self.assertEqual(inputs_obj["mergedCandidate"]["candidateId"], state["cid"])
                self.assertEqual(anchor_record["mode"], "merged-candidate")
                self.assertEqual(anchor_record["candidatePrNumber"], pr_num)
                self.assertEqual(anchor_record["originManifestBlob"], ext_blob)
                self.assertEqual(anchor_record["manifestBlob"], ext_blob)

        # Positive: unsigned follow-up passes when unedited owner PR attestation binds head and extension tree
        with self.subTest(case="unsigned_followup_with_owner_attestation"):
            state = make_state(with_followup=True, with_regen=True)
            state["pr_commits"][1]["commit"]["verification"] = {"verified": False, "reason": "unsigned"}
            state["pr_comments"] = [{
                "id": 990001,
                "issue_url": f"{base_api}/issues/{pr_num}",
                "user": {"login": "ShutenOishi", "id": 27071164, "type": "User"},
                "performed_via_github_app": None,
                "created_at": "2026-12-06T00:05:00Z",
                "updated_at": "2026-12-06T00:05:00Z",
                "body": fco.followup_attestation_command(ext, pr_num, pr_head_sha, state["ext_tree_sha"]),
            }]
            with patch.object(authority.candidate, "execute", return_value=h1_sha),                     patch.object(authority, "build_matrix", return_value=("true", matrix_entries)):
                _, _, att_bindings, _, _ = authority.prepare_merged_candidate(
                    authority.BUILD, h1_sha, comment_id, pr_num,
                    fetch=make_fetch(state), now=now, extension=ext)
            self.assertEqual(att_bindings["manifestBlob"], ext_blob)

        def _set_unsigned_with_comment(s, **overrides):
            s["pr_commits"][1]["commit"]["verification"] = {"verified": False, "reason": "unsigned"}
            comment = {
                "id": 990002,
                "issue_url": f"{base_api}/issues/{pr_num}",
                "user": {"login": "ShutenOishi", "id": 27071164, "type": "User"},
                "performed_via_github_app": None,
                "created_at": "2026-12-06T00:05:00Z",
                "updated_at": "2026-12-06T00:05:00Z",
                "body": fco.followup_attestation_command(ext, pr_num, pr_head_sha, s["ext_tree_sha"]),
            }
            comment.update(overrides)
            s["pr_comments"] = [comment]

        def _set_drifted_tree(s, commit_target, new_ext_tree_sha="b9" * 20):
            drift_root = "b1" * 20
            drift_exts = "b2" * 20
            s["trees_by_sha"][drift_root] = {
                "sha": drift_root, "truncated": False,
                "tree": [
                    {"path": ".gitattributes", "mode": "100644", "type": "blob", "sha": s["gitattributes_blob_sha"]},
                    {"path": "extensions", "mode": "040000", "type": "tree", "sha": drift_exts},
                    {"path": "metadata", "mode": "040000", "type": "tree", "sha": s["metadata_tree_sha"]},
                    {"path": "scripts", "mode": "040000", "type": "tree", "sha": s["scripts_tree_sha"]},
                ],
            }
            s["trees_by_sha"][drift_exts] = {
                "sha": drift_exts, "truncated": False,
                "tree": [{"path": ext, "mode": "040000", "type": "tree", "sha": new_ext_tree_sha}],
            }
            if commit_target == "merge":
                s["merge_commit"]["commit"]["tree"]["sha"] = drift_root
            elif commit_target == "target":
                s["commits_by_sha"][h1_sha]["commit"]["tree"]["sha"] = drift_root

        def _set_drifted_shared_script(s, commit_target, *, script_name="msvc-direct-build.ps1", new_sha="b8" * 20, new_mode="100644"):
            drift_root = "b3" * 20
            drift_scripts = "b4" * 20
            s["trees_by_sha"][drift_root] = {
                "sha": drift_root, "truncated": False,
                "tree": [
                    {"path": ".gitattributes", "mode": "100644", "type": "blob", "sha": s["gitattributes_blob_sha"]},
                    {"path": "extensions", "mode": "040000", "type": "tree", "sha": s["exts_tree_sha"]},
                    {"path": "metadata", "mode": "040000", "type": "tree", "sha": s["metadata_tree_sha"]},
                    {"path": "scripts", "mode": "040000", "type": "tree", "sha": drift_scripts},
                ],
            }
            s["trees_by_sha"][drift_scripts] = {
                "sha": drift_scripts, "truncated": False,
                "tree": [
                    {
                        "path": "central-signing-auth.py",
                        "mode": new_mode if script_name == "central-signing-auth.py" else "100644",
                        "type": "blob",
                        "sha": new_sha if script_name == "central-signing-auth.py" else "3e" * 20,
                    },
                    {
                        "path": "msvc-direct-build.ps1",
                        "mode": new_mode if script_name == "msvc-direct-build.ps1" else "100644",
                        "type": "blob",
                        "sha": new_sha if script_name == "msvc-direct-build.ps1" else s["msvc_blob_sha"],
                    },
                    {
                        "path": "pgrx-build.ps1",
                        "mode": new_mode if script_name == "pgrx-build.ps1" else "100644",
                        "type": "blob",
                        "sha": new_sha if script_name == "pgrx-build.ps1" else s["pgrx_blob_sha"],
                    },
                    {
                        "path": "resolve-matrix.ps1",
                        "mode": new_mode if script_name == "resolve-matrix.ps1" else "100644",
                        "type": "blob",
                        "sha": new_sha if script_name == "resolve-matrix.ps1" else s["resolve_matrix_blob_sha"],
                    },
                ],
            }
            if commit_target == "merge":
                s["merge_commit"]["commit"]["tree"]["sha"] = drift_root
            elif commit_target == "target":
                s["commits_by_sha"][h1_sha]["commit"]["tree"]["sha"] = drift_root

        def _set_drifted_root_input(s, commit_target, *, kind="gitattributes"):
            drift_root = "b5" * 20
            drift_meta = "b6" * 20
            drift_exts = "b7" * 20
            ga_sha = "ba" * 20 if kind == "gitattributes" else s["gitattributes_blob_sha"]
            meta_sha = drift_meta if kind == "postgresql_json" else s["metadata_tree_sha"]
            exts_sha = drift_exts if kind == "extensions_gitattributes" else s["exts_tree_sha"]
            root_entries = [
                {"path": ".gitattributes", "mode": "100644", "type": "blob", "sha": ga_sha},
                {"path": "extensions", "mode": "040000", "type": "tree", "sha": exts_sha},
                {"path": "metadata", "mode": "040000", "type": "tree", "sha": meta_sha},
                {"path": "scripts", "mode": "040000", "type": "tree", "sha": s["scripts_tree_sha"]},
            ]
            if kind == "root_cargo":
                root_entries.append({"path": ".cargo", "mode": "040000", "type": "tree", "sha": "bd" * 20})
            if kind == "root_rust_toolchain":
                root_entries.append({"path": "rust-toolchain.toml", "mode": "100644", "type": "blob", "sha": "be" * 20})
            s["trees_by_sha"][drift_root] = {
                "sha": drift_root, "truncated": False, "tree": root_entries,
            }
            if kind == "postgresql_json":
                s["trees_by_sha"][drift_meta] = {
                    "sha": drift_meta, "truncated": False,
                    "tree": [{"path": "postgresql.json", "mode": "100644", "type": "blob", "sha": "bb" * 20}],
                }
            if kind == "extensions_gitattributes":
                s["trees_by_sha"][drift_exts] = {
                    "sha": drift_exts, "truncated": False,
                    "tree": [
                        {"path": ".gitattributes", "mode": "100644", "type": "blob", "sha": "bc" * 20},
                        {"path": ext, "mode": "040000", "type": "tree", "sha": s["ext_tree_sha"]},
                    ],
                }
            if commit_target == "merge":
                s["merge_commit"]["commit"]["tree"]["sha"] = drift_root
            elif commit_target == "target":
                s["commits_by_sha"][h1_sha]["commit"]["tree"]["sha"] = drift_root

        # Positive: unrelated scripts/ change at target_main_sha passes when shared build helpers match
        with self.subTest(case="unrelated_scripts_tree_change_at_target_passes"):
            state = make_state(with_followup=True, with_regen=True)
            other_root, other_scripts = "e7" * 20, "e8" * 20
            state["trees_by_sha"][other_root] = {
                "sha": other_root, "truncated": False,
                "tree": [
                    {"path": ".gitattributes", "mode": "100644", "type": "blob", "sha": state["gitattributes_blob_sha"]},
                    {"path": "extensions", "mode": "040000", "type": "tree", "sha": state["exts_tree_sha"]},
                    {"path": "metadata", "mode": "040000", "type": "tree", "sha": state["metadata_tree_sha"]},
                    {"path": "scripts", "mode": "040000", "type": "tree", "sha": other_scripts},
                ],
            }
            state["trees_by_sha"][other_scripts] = {
                "sha": other_scripts, "truncated": False,
                "tree": [
                    {"path": "central-signing-auth.py", "mode": "100644", "type": "blob", "sha": "3e" * 20},
                    {"path": "msvc-direct-build.ps1", "mode": "100644", "type": "blob", "sha": state["msvc_blob_sha"]},
                    {"path": "pgrx-build.ps1", "mode": "100644", "type": "blob", "sha": state["pgrx_blob_sha"]},
                    {"path": "resolve-matrix.ps1", "mode": "100644", "type": "blob", "sha": state["resolve_matrix_blob_sha"]},
                    {"path": "fleet_candidate_origin.py", "mode": "100644", "type": "blob", "sha": "e9" * 20},
                ],
            }
            state["commits_by_sha"][h1_sha]["commit"]["tree"]["sha"] = other_root
            with patch.object(authority.candidate, "execute", return_value=h1_sha),                     patch.object(authority, "build_matrix", return_value=("true", matrix_entries)):
                _, _, ok_bindings, _, _ = authority.prepare_merged_candidate(
                    authority.BUILD, h1_sha, comment_id, pr_num,
                    fetch=make_fetch(state), now=now, extension=ext)
            self.assertEqual(ok_bindings["manifestBlob"], ext_blob)

        # Negative / denial tests
        denial_cases = [
            ("tag_stem_already_exists",
             lambda s: s.__setitem__("tags", [{"ref": f"refs/tags/{ext}/v2.11.3-windows.1"}]),
             "MERGED_RELEASE_ALREADY_EXISTS"),
            ("edited_comment",
             lambda s: s["comment"].__setitem__("updated_at", "2026-12-07T12:00:05Z"),
             "MERGED_CANDIDATE_ANCHOR_EDITED"),
            ("wrong_owner_comment",
             lambda s: s["comment"]["user"].__setitem__("login", "other"),
             "MERGED_CANDIDATE_ANCHOR_UNAUTHORIZED"),
            ("wrong_command_pr",
             lambda s: s["comment"].__setitem__(
                 "body", f"/pgextwin authorize-merged-candidate ext={ext} pr=999 sha={h1_sha}"),
             "INVALID_MERGED_CANDIDATE_ANCHOR"),
            ("pr_not_merged",
             lambda s: s["pr"].__setitem__("merged", False),
             "MERGED_CANDIDATE_ORIGIN_DENIED"),
            ("pr_wrong_author",
             lambda s: s["pr"]["user"].__setitem__("login", "ShutenOishi"),
             "MERGED_CANDIDATE_ORIGIN_DENIED"),
            ("pr_wrong_merger",
             lambda s: s["pr"]["merged_by"].__setitem__("id", 1),
             "MERGED_CANDIDATE_ORIGIN_DENIED"),
            ("pr_from_fork",
             lambda s: s["pr"]["head"]["repo"].__setitem__("id", 999999),
             "MERGED_CANDIDATE_ORIGIN_DENIED"),
            ("missing_origin_artifact",
             lambda s: s["artifacts"]["artifacts"].pop(),
             "MERGED_CANDIDATE_ORIGIN_DENIED"),
            ("expired_origin_artifact",
             lambda s: s["artifacts"]["artifacts"][1].__setitem__("expired", True),
             "MERGED_CANDIDATE_ORIGIN_DENIED"),
            ("pr_followup_non_owner_commit",
             lambda s: s["pr_commits"][1]["author"].__setitem__("login", "attacker"),
             "MERGED_CANDIDATE_ORIGIN_DENIED"),
            ("pr_followup_touches_p5",
             lambda s: s["pr_files"].append(
                 {"filename": "metadata/local-candidate-authority.json", "status": "modified", "sha": "a" * 40}),
             "MERGED_CANDIDATE_ORIGIN_DENIED"),
            ("pr_followup_touches_other_ext",
             lambda s: s["pr_files"].append(
                 {"filename": "extensions/hypopg/adapter.ps1", "status": "modified", "sha": "a" * 40}),
             "MERGED_CANDIDATE_ORIGIN_DENIED"),
            ("squash_merge_rejected",
             lambda s: s["merge_commit"].__setitem__("parents", [{"sha": "6" * 40}]),
             "MERGED_CANDIDATE_ORIGIN_DENIED"),
            ("manifest_changed_at_merge",
             lambda s: s["manifest_by_ref"].__setitem__(merge_commit_sha, ext_raw + b" "),
             "MERGED_CANDIDATE_ORIGIN_DENIED"),
            ("license_byte_mismatch",
             lambda s: s.__setitem__("lic_upstream", b"TAMPERED LICENSE\n"),
             "VERSIONED_LICENSE_MISMATCH"),
            ("pr_followup_signed_without_attestation",
             lambda s: s.__setitem__("pr_comments", []),
             "MERGED_CANDIDATE_ORIGIN_DENIED"),
            ("pr_followup_unsigned_without_attestation",
             lambda s: (s["pr_commits"][1]["commit"]["verification"].__setitem__("verified", False),
                        s.__setitem__("pr_comments", [])),
             "MERGED_CANDIDATE_ORIGIN_DENIED"),
            ("shared_msvc_script_drift_pr_vs_merge",
             lambda s: _set_drifted_shared_script(s, "merge", script_name="msvc-direct-build.ps1"),
             "MERGED_CANDIDATE_ORIGIN_DENIED"),
            ("shared_msvc_script_drift_merge_vs_target",
             lambda s: _set_drifted_shared_script(s, "target", script_name="msvc-direct-build.ps1"),
             "MERGED_CANDIDATE_ORIGIN_DENIED"),
            ("root_cargo_dir_added_at_target",
             lambda s: _set_drifted_root_input(s, "target", kind="root_cargo"),
             "MERGED_CANDIDATE_ORIGIN_DENIED"),
            ("root_rust_toolchain_added_at_target",
             lambda s: _set_drifted_root_input(s, "target", kind="root_rust_toolchain"),
             "MERGED_CANDIDATE_ORIGIN_DENIED"),
            ("shared_msvc_script_mode_drift",
             lambda s: _set_drifted_shared_script(s, "target", script_name="msvc-direct-build.ps1",
                                                  new_sha=s["msvc_blob_sha"], new_mode="100755"),
             "MERGED_CANDIDATE_ORIGIN_DENIED"),
            ("shared_resolve_matrix_drift_merge_vs_target",
             lambda s: _set_drifted_shared_script(s, "target", script_name="resolve-matrix.ps1"),
             "MERGED_CANDIDATE_ORIGIN_DENIED"),
            ("shared_central_signing_auth_drift_merge_vs_target",
             lambda s: _set_drifted_shared_script(s, "target", script_name="central-signing-auth.py"),
             "MERGED_CANDIDATE_ORIGIN_DENIED"),
            ("root_gitattributes_drift_pr_vs_merge",
             lambda s: _set_drifted_root_input(s, "merge", kind="gitattributes"),
             "MERGED_CANDIDATE_ORIGIN_DENIED"),
            ("root_gitattributes_drift_merge_vs_target",
             lambda s: _set_drifted_root_input(s, "target", kind="gitattributes"),
             "MERGED_CANDIDATE_ORIGIN_DENIED"),
            ("extensions_gitattributes_added_at_target",
             lambda s: _set_drifted_root_input(s, "target", kind="extensions_gitattributes"),
             "MERGED_CANDIDATE_ORIGIN_DENIED"),
            ("metadata_postgresql_json_drift_pr_vs_merge",
             lambda s: _set_drifted_root_input(s, "merge", kind="postgresql_json"),
             "MERGED_CANDIDATE_ORIGIN_DENIED"),
            ("metadata_postgresql_json_drift_merge_vs_target",
             lambda s: _set_drifted_root_input(s, "target", kind="postgresql_json"),
             "MERGED_CANDIDATE_ORIGIN_DENIED"),
            ("pr_followup_attestation_wrong_author",
             lambda s: _set_unsigned_with_comment(
                 s, user={"login": "attacker", "id": 999, "type": "User"}),
             "MERGED_CANDIDATE_ORIGIN_DENIED"),
            ("pr_followup_attestation_edited",
             lambda s: _set_unsigned_with_comment(s, updated_at="2026-12-06T00:05:05Z"),
             "MERGED_CANDIDATE_ORIGIN_DENIED"),
            ("pr_followup_attestation_via_app",
             lambda s: _set_unsigned_with_comment(s, performed_via_github_app={"id": 12345}),
             "MERGED_CANDIDATE_ORIGIN_DENIED"),
            ("pr_followup_attestation_wrong_head",
             lambda s: _set_unsigned_with_comment(
                 s, body=fco.followup_attestation_command(ext, pr_num, "0" * 40, s["ext_tree_sha"])),
             "MERGED_CANDIDATE_ORIGIN_DENIED"),
            ("pr_followup_attestation_wrong_tree",
             lambda s: _set_unsigned_with_comment(
                 s, body=fco.followup_attestation_command(ext, pr_num, pr_head_sha, "0" * 40)),
             "MERGED_CANDIDATE_ORIGIN_DENIED"),
            ("ext_tree_drift_pr_vs_merge",
             lambda s: _set_drifted_tree(s, "merge"),
             "MERGED_CANDIDATE_ORIGIN_DENIED"),
            ("ext_tree_drift_merge_vs_target",
             lambda s: _set_drifted_tree(s, "target"),
             "MERGED_CANDIDATE_ORIGIN_DENIED"),
            ("ext_tree_bad_mode",
             lambda s: s["trees_by_sha"][s["exts_tree_sha"]]["tree"][0].__setitem__("mode", "100644"),
             "MERGED_CANDIDATE_ORIGIN_DENIED"),
            ("ext_tree_truncated",
             lambda s: s["trees_by_sha"][s["exts_tree_sha"]].__setitem__("truncated", True),
             "MERGED_CANDIDATE_ORIGIN_DENIED"),
        ]
        for label, mutator, expected_code in denial_cases:
            with self.subTest(denial=label):
                state = make_state(with_followup=True, with_regen=True)
                mutator(state)
                with patch.object(authority.candidate, "execute", return_value=h1_sha), \
                        patch.object(authority, "build_matrix", return_value=("true", matrix_entries)), \
                        self.assertRaisesRegex(authority.verifier.TicketRejected, expected_code):
                    authority.prepare_merged_candidate(
                        authority.BUILD, h1_sha, comment_id, pr_num,
                        fetch=make_fetch(state), now=now, extension=ext)

        # Stale comment (> 15 min)
        state = make_state(with_followup=True, with_regen=True)
        with patch.object(authority.candidate, "execute", return_value=h1_sha), \
                patch.object(authority, "build_matrix", return_value=("true", matrix_entries)), \
                self.assertRaisesRegex(authority.verifier.TicketRejected, "MERGED_CANDIDATE_ANCHOR_STALE"):
            authority.prepare_merged_candidate(
                authority.BUILD, h1_sha, comment_id, pr_num,
                fetch=make_fetch(state), now=now + timedelta(minutes=11), extension=ext)

    def test_path_a_v2_owner_expected_count_followup_positive_and_negatives(self):
        """Exact hypopg 1.4.6 scenario: bot origin has stale expectedCount=13, owner follow-up updates to 15."""
        from datetime import datetime, timezone
        fco = authority.fleet_candidate_origin
        ext = "hypopg"
        upstream_repo = "HypoPG/hypopg"
        upstream_commit = "32e0f751ef2bda3fa94ad1385604bf50b968d6f0"
        h0_sha = "688f98e82295614bc0eea8cdca8202b0dae0df26"
        origin_head_sha = "a868d7013faf48c8b043fc61da5bf22b6d7ed698"
        followup_sha = "cd7e49076f0fa0f07cd6a109f4366cc15ce4bcf9"
        pr_head_sha = "f8d16b1e9c34377ddbc1d19089b55d808689e355"
        merge_commit_sha = "c33d467c96ca79dd61d6cc40ae96c892cfeb10e8"
        h2_sha = "9" * 40
        pr_num = 891
        comment_id = 7469000001
        run_id = 47705635653
        decision_art_id = 16011132231
        origin_art_id = 16010907547
        now = datetime(2026, 12, 7, 1, 5, 0, tzinfo=timezone.utc)
        base_api = authority.API + authority.BUILD
        policy_raw = (ROOT / authority.AUTHORITY).read_bytes()
        registry_raw = (ROOT / authority.MANIFEST).read_bytes()
        lic_bytes = b"PostgreSQL License\n"
        registry_doc = json.loads(registry_raw.decode("utf-8"))
        fleet_strategy = next(
            row["strategy"] for row in registry_doc["entries"]
            if row["repository"] == f"pgextwin/{ext}"
        )

        def make_manifest(expected_count=15, **overrides):
            doc = {
                "schemaVersion": 1,
                "name": ext,
                "postgresql": {"majors": [15, 19]},
                "upstream": {
                    "repository": upstream_repo,
                    "ref": "1.4.6",
                    "version": "1.4.6",
                    "commit": upstream_commit,
                },
                "packaging": {
                    "files": [
                        {"source": "buildOutput", "path": "hypopg.dll",
                         "destination": "lib/hypopg.dll", "targets": ["install", "zip"]},
                        {"source": "upstream", "path": "hypopg--*.sql",
                         "destination": "share/extension/{fileName}", "targets": ["install", "zip"],
                         "expectedCount": expected_count, "requiredMatches": ["hypopg--{version}.sql"]},
                    ]
                },
                "license": {"verifyAgainstUpstream": True},
                "watch": {"strategy": fleet_strategy, "prereleases": False},
            }
            doc.update(overrides)
            return doc

        origin_doc = make_manifest(expected_count=13)
        origin_raw = json.dumps(origin_doc, indent=2).encode("utf-8")
        origin_blob = hashlib.sha1(f"blob {len(origin_raw)}\0".encode() + origin_raw).hexdigest()

        matrix_entries = [
            {"major": 15, "upstreamCommit": upstream_commit, "upstreamRef": "1.4.6",
             "upstreamVersion": "1.4.6",
             "licenseFiles": [{"repositoryPath": "licenses/LICENSE", "upstreamPath": "LICENSE"}]},
            {"major": 19, "upstreamCommit": upstream_commit, "upstreamRef": "1.4.6",
             "upstreamVersion": "1.4.6",
             "licenseFiles": [{"repositoryPath": "licenses/LICENSE", "upstreamPath": "LICENSE"}]},
        ]
        updates = [{
            "major": None, "oldRef": "1.4.5", "oldVersion": "1.4.5",
            "ref": "1.4.6", "version": "1.4.6", "commit": upstream_commit,
            "notes": f"https://github.com/{upstream_repo}/releases/tag/1.4.6",
            "pinOnly": False, "initialOnly": False,
        }]
        cid = fco._root_candidate_id({"repository": upstream_repo, "updates": updates})
        branch = f"auto-candidate/{ext}/{cid}"

        def b64_file(path, raw):
            blob = hashlib.sha1(f"blob {len(raw)}\0".encode() + raw).hexdigest()
            return {"path": path, "encoding": "base64", "size": len(raw), "sha": blob,
                    "content": base64.b64encode(raw).decode()}

        def make_state(target_raw, *, pr_head=pr_head_sha, merge_raw=None, with_followup=True):
            target_blob = hashlib.sha1(f"blob {len(target_raw)}\0".encode() + target_raw).hexdigest()
            record = {
                "schemaVersion": 1, "repository": authority.BUILD,
                "repositoryId": fco.APP["buildRepositoryId"],
                "appId": fco.APP["appId"], "botUserId": fco.APP["botUserId"],
                "runId": run_id, "runAttempt": 1, "runSha": h0_sha,
                "decisionArtifactId": decision_art_id,
                "baseSha": h0_sha, "headSha": origin_head_sha, "manifestBlob": origin_blob,
                "decision": {
                    "schemaVersion": 1, "extension": ext, "repository": upstream_repo,
                    "detectedAt": "2026-12-06T21:44:35Z", "releasePolicy": "manual-only",
                    "status": "candidate", "updates": updates,
                    "candidateId": cid, "branch": branch,
                },
            }
            origin_art_name = fco.artifact_name(authority.BUILD, record, pr_num)
            owner_user = {"login": "ShutenOishi", "id": 27071164, "type": "User"}
            bot_user = {"login": fco.BOT, "id": fco.APP["botUserId"], "type": "Bot"}
            build_repo = {"id": fco.APP["buildRepositoryId"], "full_name": authority.BUILD}
            pr_body = f"<!-- pgextwin-candidate:v1:{cid} -->\n{fco.marker(record)}\n"
            root_tree_sha = "c1" * 20
            exts_tree_sha = "c2" * 20
            ext_tree_sha = "c3" * 20
            scripts_tree_sha = "c4" * 20
            msvc_blob_sha = "c5" * 20
            pgrx_blob_sha = "c6" * 20
            resolve_matrix_blob_sha = "c7" * 20
            metadata_tree_sha = "c8" * 20
            pg_json_blob_sha = "c9" * 20
            gitattributes_blob_sha = "ca" * 20
            signed_ver = {"verified": True, "reason": "valid"}
            commits = [{"sha": origin_head_sha, "author": bot_user}]
            pr_comments = []
            if with_followup:
                commits.append({
                    "sha": followup_sha, "author": dict(owner_user), "committer": dict(owner_user),
                    "commit": {"verification": dict(signed_ver)},
                })
                commits.append({
                    "sha": pr_head, "author": dict(owner_user), "committer": dict(owner_user),
                    "commit": {"verification": dict(signed_ver)},
                })
                pr_comments.append({
                    "id": 990100,
                    "issue_url": f"{base_api}/issues/{pr_num}",
                    "user": dict(owner_user),
                    "performed_via_github_app": None,
                    "created_at": "2026-12-07T00:20:00Z",
                    "updated_at": "2026-12-07T00:20:00Z",
                    "body": fco.followup_attestation_command(ext, pr_num, pr_head, ext_tree_sha),
                })
            return {
                "target_blob": target_blob,
                "root_tree_sha": root_tree_sha,
                "exts_tree_sha": exts_tree_sha,
                "ext_tree_sha": ext_tree_sha,
                "scripts_tree_sha": scripts_tree_sha,
                "msvc_blob_sha": msvc_blob_sha,
                "pgrx_blob_sha": pgrx_blob_sha,
                "resolve_matrix_blob_sha": resolve_matrix_blob_sha,
                "metadata_tree_sha": metadata_tree_sha,
                "pg_json_blob_sha": pg_json_blob_sha,
                "gitattributes_blob_sha": gitattributes_blob_sha,
                "pr_comments": pr_comments,
                "commits_by_sha": {
                    pr_head: {"sha": pr_head, "commit": {"tree": {"sha": root_tree_sha}}},
                    h2_sha: {"sha": h2_sha, "commit": {"tree": {"sha": root_tree_sha}}},
                },
                "trees_by_sha": {
                    root_tree_sha: {
                        "sha": root_tree_sha, "truncated": False,
                        "tree": [
                            {"path": ".gitattributes", "mode": "100644", "type": "blob", "sha": gitattributes_blob_sha},
                            {"path": "extensions", "mode": "040000", "type": "tree", "sha": exts_tree_sha},
                            {"path": "metadata", "mode": "040000", "type": "tree", "sha": metadata_tree_sha},
                            {"path": "scripts", "mode": "040000", "type": "tree", "sha": scripts_tree_sha},
                        ],
                    },
                    exts_tree_sha: {
                        "sha": exts_tree_sha, "truncated": False,
                        "tree": [{"path": ext, "mode": "040000", "type": "tree", "sha": ext_tree_sha}],
                    },
                    metadata_tree_sha: {
                        "sha": metadata_tree_sha, "truncated": False,
                        "tree": [{"path": "postgresql.json", "mode": "100644", "type": "blob", "sha": pg_json_blob_sha}],
                    },
                    scripts_tree_sha: {
                        "sha": scripts_tree_sha, "truncated": False,
                        "tree": [
                            {"path": "central-signing-auth.py", "mode": "100644", "type": "blob", "sha": "3e" * 20},
                            {"path": "msvc-direct-build.ps1", "mode": "100644", "type": "blob", "sha": msvc_blob_sha},
                            {"path": "pgrx-build.ps1", "mode": "100644", "type": "blob", "sha": pgrx_blob_sha},
                            {"path": "resolve-matrix.ps1", "mode": "100644", "type": "blob", "sha": resolve_matrix_blob_sha},
                        ],
                    },
                },
                "manifest_by_ref": {
                    h2_sha: target_raw,
                    merge_commit_sha: target_raw if merge_raw is None else merge_raw,
                    pr_head: target_raw,
                    origin_head_sha: origin_raw,
                },
                "issue": {"number": 311, "state": "open"},
                "comment": {
                    "id": comment_id, "issue_url": f"{base_api}/issues/311",
                    "user": dict(owner_user),
                    "created_at": "2026-12-07T01:00:00Z", "updated_at": "2026-12-07T01:00:00Z",
                    "body": f"/pgextwin authorize-merged-candidate ext={ext} pr={pr_num} sha={h2_sha}",
                },
                "pr": {
                    "number": pr_num, "state": "closed", "merged": True,
                    "merged_at": "2026-12-07T00:25:46Z", "merge_commit_sha": merge_commit_sha,
                    "created_at": "2026-12-06T21:45:43Z",
                    "user": dict(bot_user), "merged_by": dict(owner_user),
                    "performed_via_github_app": {"id": fco.APP["appId"]},
                    "body": pr_body,
                    "head": {"ref": branch, "sha": pr_head, "repo": dict(build_repo)},
                    "base": {"ref": "main", "sha": h0_sha, "repo": dict(build_repo)},
                },
                "run": {
                    "id": run_id, "event": "schedule", "path": fco.WATCH,
                    "head_branch": "main", "head_sha": h0_sha, "run_attempt": 1,
                    "status": "completed", "conclusion": "success",
                    "created_at": "2026-12-06T21:42:00Z",
                    "repository": dict(build_repo), "head_repository": dict(build_repo),
                },
                "jobs": {
                    "total_count": 2,
                    "jobs": [
                        {"name": "readonly-fleet", "run_id": run_id, "run_attempt": 1,
                         "head_sha": h0_sha, "status": "completed", "conclusion": "success",
                         "completed_at": "2026-12-06T21:43:00Z"},
                        {"name": f"propose / Bind fleet candidate {ext}", "run_id": run_id,
                         "run_attempt": 1, "head_sha": h0_sha, "status": "completed", "conclusion": "success",
                         "started_at": "2026-12-06T21:45:00Z", "completed_at": "2026-12-06T21:46:10Z",
                         "steps": [{"name": fco.UPLOAD_STEP, "status": "completed", "conclusion": "success",
                                    "started_at": "2026-12-06T21:45:50Z", "completed_at": "2026-12-06T21:46:00Z"}]},
                    ],
                },
                "artifacts": {
                    "total_count": 2,
                    "artifacts": [
                        {"id": decision_art_id, "name": f"candidate-decision-{ext}", "expired": False,
                         "digest": "sha256:" + "c" * 64, "size_in_bytes": 485,
                         "created_at": "2026-12-06T21:44:40Z",
                         "workflow_run": {"id": run_id, "repository_id": fco.APP["buildRepositoryId"],
                                          "head_repository_id": fco.APP["buildRepositoryId"],
                                          "head_branch": "main", "head_sha": h0_sha}},
                        {"id": origin_art_id, "name": origin_art_name, "expired": False,
                         "digest": "sha256:" + "d" * 64, "size_in_bytes": 741,
                         "created_at": "2026-12-06T21:45:55Z",
                         "workflow_run": {"id": run_id, "repository_id": fco.APP["buildRepositoryId"],
                                          "head_repository_id": fco.APP["buildRepositoryId"],
                                          "head_branch": "main", "head_sha": h0_sha}},
                    ],
                },
                "origin_commit": {
                    "sha": origin_head_sha, "parents": [{"sha": h0_sha}],
                    "commit": {"tree": {"sha": root_tree_sha}},
                    "files": [{"filename": f"extensions/{ext}/extension.json", "status": "modified",
                               "sha": origin_blob}],
                },
                "pr_commits": commits,
                "pr_files": [{"filename": f"extensions/{ext}/extension.json", "status": "modified",
                              "sha": target_blob}],
                "merge_commit": {
                    "sha": merge_commit_sha, "parents": [{"sha": "b" * 40}, {"sha": pr_head}],
                    "commit": {"tree": {"sha": root_tree_sha}},
                },
            }

        def make_fetch(state):
            def fetch(url):
                if url == f"{base_api}/branches/main":
                    return {"name": "main", "protected": True, "commit": {"sha": h2_sha}}
                if url == base_api:
                    return {"full_name": authority.BUILD, "default_branch": "main",
                            "id": fco.APP["buildRepositoryId"]}
                if url == f"{base_api}/contents/{authority.AUTHORITY}?ref={h2_sha}":
                    return b64_file(authority.AUTHORITY, policy_raw)
                if url == f"{base_api}/contents/{authority.MANIFEST}?ref={h2_sha}":
                    return b64_file(authority.MANIFEST, registry_raw)
                if url == f"{base_api}/issues/311":
                    return state["issue"]
                if url == f"{base_api}/issues/comments/{comment_id}":
                    return state["comment"]
                if url.startswith(f"{base_api}/git/matching-refs/tags/{ext}/"):
                    return []
                if url == f"{base_api}/pulls/{pr_num}":
                    return state["pr"]
                if url == f"{base_api}/pulls/{pr_num}/commits?per_page=100":
                    return state["pr_commits"]
                if url == f"{base_api}/pulls/{pr_num}/files?per_page=100":
                    return state["pr_files"]
                if url == f"{base_api}/actions/runs/{run_id}":
                    return state["run"]
                if url == f"{base_api}/actions/runs/{run_id}/attempts/1/jobs?per_page=100":
                    return state["jobs"]
                if url == f"{base_api}/actions/runs/{run_id}/artifacts?per_page=100":
                    return state["artifacts"]
                if url == f"{base_api}/commits/{origin_head_sha}":
                    return state["origin_commit"]
                if url == f"{base_api}/commits/{merge_commit_sha}":
                    return state["merge_commit"]
                if url.startswith(f"{base_api}/commits/"):
                    csha = url.removeprefix(f"{base_api}/commits/")
                    if csha in state["commits_by_sha"]:
                        return state["commits_by_sha"][csha]
                if url.startswith(f"{base_api}/git/trees/"):
                    tsha = url.removeprefix(f"{base_api}/git/trees/")
                    if tsha in state["trees_by_sha"]:
                        return state["trees_by_sha"][tsha]
                if url == f"{base_api}/issues/{pr_num}/comments?per_page=100":
                    return state["pr_comments"]
                if url.startswith(f"{base_api}/compare/"):
                    left = url.removeprefix(f"{base_api}/compare/").split("...", 1)[0]
                    return {"status": "ahead", "merge_base_commit": {"sha": left}}
                if url.startswith(f"{base_api}/contents/extensions/{ext}/extension.json?ref="):
                    ref = url.split("?ref=", 1)[1]
                    return b64_file(f"extensions/{ext}/extension.json", state["manifest_by_ref"][ref])
                if url.startswith(f"{authority.API}{upstream_repo}/contents/"):
                    rel = url.removeprefix(f"{authority.API}{upstream_repo}/contents/").split("?", 1)[0]
                    return b64_file(rel, lic_bytes)
                if url.startswith(f"{base_api}/contents/extensions/{ext}/licenses/"):
                    rel = url.removeprefix(f"{base_api}/contents/").split("?", 1)[0]
                    return b64_file(rel, lic_bytes)
                raise AssertionError(f"unexpected URL: {url}")
            return fetch

        # Positive: owner follow-up updates expectedCount 13 -> 15 on PR #891, H2 ahead of H1
        target_raw = json.dumps(make_manifest(expected_count=15), indent=2).encode("utf-8")
        state = make_state(target_raw)
        with patch.object(authority.candidate, "execute", return_value=h2_sha), \
                patch.object(authority, "build_matrix", return_value=("true", matrix_entries)):
            pol, repos, bindings, raw_inputs, anchor_record = authority.prepare_merged_candidate(
                authority.BUILD, h2_sha, comment_id, pr_num,
                fetch=make_fetch(state), now=now, extension=ext)
        self.assertEqual(bindings["manifestBlob"], state["target_blob"])
        inputs_obj = json.loads(raw_inputs)
        self.assertEqual(inputs_obj["mergedCandidate"]["originManifestBlob"], origin_blob)
        self.assertEqual(inputs_obj["mergedCandidate"]["manifestBlob"], state["target_blob"])
        self.assertEqual(anchor_record["originManifestBlob"], origin_blob)
        self.assertEqual(anchor_record["manifestBlob"], state["target_blob"])

        # Negative tampering cases on owner manifest edits
        bad_upstream = make_manifest(expected_count=15)
        bad_upstream["upstream"]["commit"] = "0" * 40
        bad_path = make_manifest(expected_count=15)
        bad_path["packaging"]["files"][1]["path"] = "*.sql"
        bad_req = make_manifest(expected_count=15)
        bad_req["packaging"]["files"][1]["requiredMatches"] = []
        bad_extra_row = make_manifest(expected_count=15)
        bad_extra_row["packaging"]["files"].append(
            {"source": "upstream", "path": "extra.sql", "destination": "share/extension/extra.sql",
             "targets": ["zip"]})
        bad_license = make_manifest(expected_count=15)
        bad_license["license"]["files"] = [{"repositoryPath": "licenses/OTHER", "upstreamPath": "OTHER"}]
        bad_zero = make_manifest(expected_count=0)
        bad_bool = make_manifest(expected_count=True)
        whitespace_only = json.dumps(origin_doc, indent=4).encode("utf-8")

        # Positive: owner follow-up updates expectedCount + requiredMatches + extension-local files
        # and lands via 1-parent squash merge with exact file/blob parity (pgq 3.5.3 scenario).
        req_updated_doc = make_manifest(expected_count=15)
        req_updated_doc["packaging"]["files"][1]["requiredMatches"] = [
            "hypopg--{version}.sql", "hypopg--1.4.5--1.4.6.sql",
        ]
        req_updated_raw = json.dumps(req_updated_doc, indent=2).encode("utf-8")
        squash_state = make_state(req_updated_raw)
        ext_local_files = [
            {"filename": f"extensions/{ext}/extension.json", "status": "modified",
             "sha": squash_state["target_blob"]},
            {"filename": f"extensions/{ext}/adapter.ps1", "status": "modified", "sha": "e" * 40},
            {"filename": f"extensions/{ext}/README.md", "status": "modified", "sha": "f" * 40},
            {"filename": f"extensions/{ext}/tests/test-contract.json", "status": "modified", "sha": "1" * 40},
        ]
        squash_state["pr_files"] = list(ext_local_files)
        squash_state["merge_commit"] = {
            "sha": merge_commit_sha,
            "parents": [{"sha": h0_sha}],
            "commit": {"tree": {"sha": squash_state["root_tree_sha"]}},
            "files": list(reversed(ext_local_files)),
        }
        with patch.object(authority.candidate, "execute", return_value=h2_sha),                 patch.object(authority, "build_matrix", return_value=("true", matrix_entries)):
            _, _, sq_bindings, sq_raw_inputs, sq_anchor = authority.prepare_merged_candidate(
                authority.BUILD, h2_sha, comment_id, pr_num,
                fetch=make_fetch(squash_state), now=now, extension=ext)
        self.assertEqual(sq_bindings["manifestBlob"], squash_state["target_blob"])
        sq_inputs_obj = json.loads(sq_raw_inputs)
        self.assertEqual(sq_inputs_obj["mergedCandidate"]["originManifestBlob"], origin_blob)
        self.assertEqual(sq_inputs_obj["mergedCandidate"]["manifestBlob"], squash_state["target_blob"])
        self.assertEqual(sq_anchor["manifestBlob"], squash_state["target_blob"])

        # Negative tampering cases on requiredMatches and 1-parent squash commits
        bad_req_dup = make_manifest(expected_count=15)
        bad_req_dup["packaging"]["files"][1]["requiredMatches"] = [
            "hypopg--{version}.sql", "hypopg--{version}.sql",
        ]
        bad_req_traversal = make_manifest(expected_count=15)
        bad_req_traversal["packaging"]["files"][1]["requiredMatches"] = ["../hypopg--1.4.6.sql"]
        bad_req_slash = make_manifest(expected_count=15)
        bad_req_slash["packaging"]["files"][1]["requiredMatches"] = ["sub/hypopg--1.4.6.sql"]
        bad_req_added = make_manifest(expected_count=15)
        bad_req_added["packaging"]["files"][0]["requiredMatches"] = ["hypopg.dll"]
        bad_req_removed = make_manifest(expected_count=15)
        del bad_req_removed["packaging"]["files"][1]["requiredMatches"]

        bad_squash_extra_file = make_state(req_updated_raw)
        bad_squash_extra_file["pr_files"] = list(ext_local_files)
        bad_squash_extra_file["merge_commit"] = {
            "sha": merge_commit_sha, "parents": [{"sha": h0_sha}],
            "commit": {"tree": {"sha": bad_squash_extra_file["root_tree_sha"]}},
            "files": list(ext_local_files) + [
                {"filename": f"extensions/{ext}/extra.sql", "status": "added", "sha": "2" * 40},
            ],
        }
        bad_squash_altered_blob = make_state(req_updated_raw)
        bad_squash_altered_blob["pr_files"] = list(ext_local_files)
        tampered_files = [dict(f) for f in ext_local_files]
        tampered_files[1]["sha"] = "0" * 40
        bad_squash_altered_blob["merge_commit"] = {
            "sha": merge_commit_sha, "parents": [{"sha": h0_sha}],
            "commit": {"tree": {"sha": bad_squash_altered_blob["root_tree_sha"]}},
            "files": tampered_files,
        }
        bad_squash_missing_files = make_state(req_updated_raw)
        bad_squash_missing_files["pr_files"] = list(ext_local_files)
        bad_squash_missing_files["merge_commit"] = {
            "sha": merge_commit_sha, "parents": [{"sha": h0_sha}],
            "commit": {"tree": {"sha": bad_squash_missing_files["root_tree_sha"]}},
        }
        # Squash merge where changed files/blobs match, but inherited squash-parent extension tree differs!
        bad_squash_inherited_drift = make_state(req_updated_raw)
        bad_squash_inherited_drift["pr_files"] = list(ext_local_files)
        drift_root, drift_exts, drift_ext = "d1" * 20, "d2" * 20, "d3" * 20
        bad_squash_inherited_drift["trees_by_sha"][drift_root] = {
            "sha": drift_root, "truncated": False,
            "tree": [
                {"path": ".gitattributes", "mode": "100644", "type": "blob", "sha": bad_squash_inherited_drift["gitattributes_blob_sha"]},
                {"path": "extensions", "mode": "040000", "type": "tree", "sha": drift_exts},
                {"path": "metadata", "mode": "040000", "type": "tree", "sha": bad_squash_inherited_drift["metadata_tree_sha"]},
                {"path": "scripts", "mode": "040000", "type": "tree", "sha": bad_squash_inherited_drift["scripts_tree_sha"]},
            ],
        }
        bad_squash_inherited_drift["trees_by_sha"][drift_exts] = {
            "sha": drift_exts, "truncated": False,
            "tree": [{"path": ext, "mode": "040000", "type": "tree", "sha": drift_ext}],
        }
        bad_squash_inherited_drift["merge_commit"] = {
            "sha": merge_commit_sha, "parents": [{"sha": h0_sha}],
            "commit": {"tree": {"sha": drift_root}},
            "files": list(ext_local_files),
        }
        bad_three_parents = make_state(req_updated_raw)
        bad_three_parents["merge_commit"] = {
            "sha": merge_commit_sha,
            "commit": {"tree": {"sha": bad_three_parents["root_tree_sha"]}},
            "parents": [{"sha": h0_sha}, {"sha": pr_head_sha}, {"sha": "3" * 40}],
        }

        for label, bad_state in (
            ("altered_upstream_commit", make_state(json.dumps(bad_upstream, indent=2).encode("utf-8"))),
            ("altered_glob_path", make_state(json.dumps(bad_path, indent=2).encode("utf-8"))),
            ("altered_required_matches", make_state(json.dumps(bad_req, indent=2).encode("utf-8"))),
            ("added_packaging_row", make_state(json.dumps(bad_extra_row, indent=2).encode("utf-8"))),
            ("altered_license_section", make_state(json.dumps(bad_license, indent=2).encode("utf-8"))),
            ("zero_expected_count", make_state(json.dumps(bad_zero, indent=2).encode("utf-8"))),
            ("bool_expected_count", make_state(json.dumps(bad_bool, indent=2).encode("utf-8"))),
            ("whitespace_only_without_count_change", make_state(whitespace_only)),
            ("unmodified_pr_head_cannot_change_blob",
             make_state(target_raw, pr_head=origin_head_sha, with_followup=False)),
            ("post_merge_manifest_drift", make_state(target_raw, merge_raw=origin_raw)),
            ("duplicate_required_matches", make_state(json.dumps(bad_req_dup, indent=2).encode("utf-8"))),
            ("traversal_required_matches", make_state(json.dumps(bad_req_traversal, indent=2).encode("utf-8"))),
            ("slash_required_matches", make_state(json.dumps(bad_req_slash, indent=2).encode("utf-8"))),
            ("added_required_matches_key", make_state(json.dumps(bad_req_added, indent=2).encode("utf-8"))),
            ("removed_required_matches_key", make_state(json.dumps(bad_req_removed, indent=2).encode("utf-8"))),
            ("squash_merge_extra_file", bad_squash_extra_file),
            ("squash_merge_altered_blob", bad_squash_altered_blob),
            ("squash_merge_missing_files", bad_squash_missing_files),
            ("squash_merge_inherited_parent_tree_drift", bad_squash_inherited_drift),
            ("three_parent_merge_commit", bad_three_parents),
        ):
            with self.subTest(tamper=label), \
                    patch.object(authority.candidate, "execute", return_value=h2_sha), \
                    patch.object(authority, "build_matrix", return_value=("true", matrix_entries)), \
                    self.assertRaisesRegex(authority.verifier.TicketRejected, "MERGED_CANDIDATE_ORIGIN_DENIED"):
                authority.prepare_merged_candidate(
                    authority.BUILD, h2_sha, comment_id, pr_num,
                    fetch=make_fetch(bad_state), now=now, extension=ext)

    def test_path_a_v2_pg_tle_shared_msvc_helper_parity_and_drift(self):
        """pg_tle dot-sources scripts/msvc-direct-build.ps1 from target-main; drift must fail closed."""
        fco = authority.fleet_candidate_origin
        ext = "pg_tle"
        adapter_text = (ROOT / "extensions" / ext / "adapter.ps1").read_text(encoding="utf-8")
        self.assertIn("scripts\\msvc-direct-build.ps1", adapter_text)
        ext_raw = (ROOT / "extensions" / ext / "extension.json").read_bytes()
        ext_doc = json.loads(ext_raw.decode("utf-8"))
        ext_blob = hashlib.sha1(f"blob {len(ext_raw)}\0".encode() + ext_raw).hexdigest()
        upstream_repo = ext_doc["upstream"]["repository"]
        upstream_commit = ext_doc["upstream"]["commit"]
        h0_sha = "1" * 40
        origin_head_sha = "2" * 40
        merge_commit_sha = "4" * 40
        target_main_sha = "5" * 40
        pr_num = 1099
        run_id = 49999999999
        decision_art_id = 16999999991
        origin_art_id = 16999999992
        updates = [{
            "major": None, "oldRef": "v1.4.0", "oldVersion": "1.4.0",
            "ref": ext_doc["upstream"]["ref"], "version": ext_doc["upstream"]["version"],
            "commit": upstream_commit, "notes": f"https://github.com/{upstream_repo}/releases",
            "pinOnly": False, "initialOnly": False,
        }]
        cid = fco._root_candidate_id({"repository": upstream_repo, "updates": updates})
        branch = f"auto-candidate/{ext}/{cid}"
        record = {
            "schemaVersion": 1, "repository": authority.BUILD,
            "repositoryId": fco.APP["buildRepositoryId"],
            "appId": fco.APP["appId"], "botUserId": fco.APP["botUserId"],
            "runId": run_id, "runAttempt": 1, "runSha": h0_sha,
            "decisionArtifactId": decision_art_id,
            "baseSha": h0_sha, "headSha": origin_head_sha, "manifestBlob": ext_blob,
            "decision": {
                "schemaVersion": 1, "extension": ext, "repository": upstream_repo,
                "detectedAt": "2026-12-14T20:00:00Z", "releasePolicy": "manual-only",
                "status": "candidate", "updates": updates,
                "candidateId": cid, "branch": branch,
            },
        }
        origin_art_name = fco.artifact_name(authority.BUILD, record, pr_num)
        owner_user = {"login": "ShutenOishi", "id": 27071164, "type": "User"}
        bot_user = {"login": fco.BOT, "id": fco.APP["botUserId"], "type": "Bot"}
        build_repo = {"id": fco.APP["buildRepositoryId"], "full_name": authority.BUILD}
        root_tree, exts_tree, ext_tree = "a1" * 20, "a2" * 20, "a3" * 20
        scripts_tree, msvc_blob, pgrx_blob, resolve_blob = "a4" * 20, "a5" * 20, "a6" * 20, "a7" * 20
        meta_tree, pg_json_blob, ga_blob = "a8" * 20, "a9" * 20, "aa" * 20
        drift_root, drift_scripts, drifted_msvc = "d1" * 20, "d2" * 20, "d5" * 20
        manifest_path = f"extensions/{ext}/extension.json"
        pr_files = [{"filename": manifest_path, "status": "modified", "sha": ext_blob}]
        b64_manifest = {
            "path": manifest_path, "encoding": "base64", "size": len(ext_raw), "sha": ext_blob,
            "content": base64.b64encode(ext_raw).decode(),
        }

        def run_case(*, merge_root_tree=root_tree, target_root_tree=root_tree):
            routes = {
                f"repos/{authority.BUILD}/pulls/{pr_num}": {
                    "number": pr_num, "state": "closed", "merged": True,
                    "merged_at": "2026-12-14T21:00:00Z", "merge_commit_sha": merge_commit_sha,
                    "created_at": "2026-12-14T20:05:00Z",
                    "user": dict(bot_user), "merged_by": dict(owner_user),
                    "performed_via_github_app": {"id": fco.APP["appId"]},
                    "body": f"<!-- pgextwin-candidate:v1:{cid} -->\n{fco.marker(record)}\n",
                    "head": {"ref": branch, "sha": origin_head_sha, "repo": dict(build_repo)},
                    "base": {"ref": "main", "sha": h0_sha, "repo": dict(build_repo)},
                },
                f"repos/{authority.BUILD}/pulls/{pr_num}/files?per_page=100": pr_files,
                f"repos/{authority.BUILD}/actions/runs/{run_id}": {
                    "id": run_id, "event": "schedule", "path": fco.WATCH,
                    "head_branch": "main", "head_sha": h0_sha, "run_attempt": 1,
                    "status": "completed", "conclusion": "success",
                    "created_at": "2026-12-14T20:00:00Z",
                    "repository": dict(build_repo), "head_repository": dict(build_repo),
                },
                f"repos/{authority.BUILD}/actions/runs/{run_id}/attempts/1/jobs?per_page=100": {
                    "total_count": 2,
                    "jobs": [
                        {"name": "readonly-fleet", "run_id": run_id, "run_attempt": 1, "head_sha": h0_sha,
                         "status": "completed", "conclusion": "success", "completed_at": "2026-12-14T20:01:00Z"},
                        {"name": f"propose / Bind fleet candidate {ext}", "run_id": run_id, "run_attempt": 1,
                         "head_sha": h0_sha, "status": "completed", "conclusion": "success",
                         "started_at": "2026-12-14T20:03:00Z", "completed_at": "2026-12-14T20:08:00Z",
                         "steps": [{"name": fco.UPLOAD_STEP, "status": "completed", "conclusion": "success",
                                    "started_at": "2026-12-14T20:06:00Z", "completed_at": "2026-12-14T20:07:00Z"}]},
                    ],
                },
                f"repos/{authority.BUILD}/actions/runs/{run_id}/artifacts?per_page=100": {
                    "total_count": 2,
                    "artifacts": [
                        {"id": decision_art_id, "name": f"candidate-decision-{ext}", "expired": False,
                         "digest": "sha256:" + "c" * 64, "size_in_bytes": 485,
                         "created_at": "2026-12-14T20:02:00Z",
                         "workflow_run": {"id": run_id, "repository_id": fco.APP["buildRepositoryId"],
                                          "head_repository_id": fco.APP["buildRepositoryId"],
                                          "head_branch": "main", "head_sha": h0_sha}},
                        {"id": origin_art_id, "name": origin_art_name, "expired": False,
                         "digest": "sha256:" + "d" * 64, "size_in_bytes": 741,
                         "created_at": "2026-12-14T20:06:30Z",
                         "workflow_run": {"id": run_id, "repository_id": fco.APP["buildRepositoryId"],
                                          "head_repository_id": fco.APP["buildRepositoryId"],
                                          "head_branch": "main", "head_sha": h0_sha}},
                    ],
                },
                f"repos/{authority.BUILD}/commits/{origin_head_sha}": {
                    "sha": origin_head_sha, "parents": [{"sha": h0_sha}],
                    "commit": {"tree": {"sha": root_tree}}, "files": pr_files,
                },
                f"repos/{authority.BUILD}/commits/{merge_commit_sha}": {
                    "sha": merge_commit_sha, "parents": [{"sha": h0_sha}],
                    "commit": {"tree": {"sha": merge_root_tree}}, "files": pr_files,
                },
                f"repos/{authority.BUILD}/commits/{target_main_sha}": {
                    "sha": target_main_sha, "commit": {"tree": {"sha": target_root_tree}},
                },
                f"repos/{authority.BUILD}/git/trees/{root_tree}": {
                    "sha": root_tree, "truncated": False,
                    "tree": [
                        {"path": ".gitattributes", "mode": "100644", "type": "blob", "sha": ga_blob},
                        {"path": "extensions", "mode": "040000", "type": "tree", "sha": exts_tree},
                        {"path": "metadata", "mode": "040000", "type": "tree", "sha": meta_tree},
                        {"path": "scripts", "mode": "040000", "type": "tree", "sha": scripts_tree},
                    ],
                },
                f"repos/{authority.BUILD}/git/trees/{exts_tree}": {
                    "sha": exts_tree, "truncated": False,
                    "tree": [{"path": ext, "mode": "040000", "type": "tree", "sha": ext_tree}],
                },
                f"repos/{authority.BUILD}/git/trees/{meta_tree}": {
                    "sha": meta_tree, "truncated": False,
                    "tree": [{"path": "postgresql.json", "mode": "100644", "type": "blob", "sha": pg_json_blob}],
                },
                f"repos/{authority.BUILD}/git/trees/{scripts_tree}": {
                    "sha": scripts_tree, "truncated": False,
                    "tree": [
                        {"path": "central-signing-auth.py", "mode": "100644", "type": "blob", "sha": "3e" * 20},
                        {"path": "msvc-direct-build.ps1", "mode": "100644", "type": "blob", "sha": msvc_blob},
                        {"path": "pgrx-build.ps1", "mode": "100644", "type": "blob", "sha": pgrx_blob},
                        {"path": "resolve-matrix.ps1", "mode": "100644", "type": "blob", "sha": resolve_blob},
                    ],
                },
                f"repos/{authority.BUILD}/git/trees/{drift_root}": {
                    "sha": drift_root, "truncated": False,
                    "tree": [
                        {"path": ".gitattributes", "mode": "100644", "type": "blob", "sha": ga_blob},
                        {"path": "extensions", "mode": "040000", "type": "tree", "sha": exts_tree},
                        {"path": "metadata", "mode": "040000", "type": "tree", "sha": meta_tree},
                        {"path": "scripts", "mode": "040000", "type": "tree", "sha": drift_scripts},
                    ],
                },
                f"repos/{authority.BUILD}/git/trees/{drift_scripts}": {
                    "sha": drift_scripts, "truncated": False,
                    "tree": [
                        {"path": "central-signing-auth.py", "mode": "100644", "type": "blob", "sha": "3e" * 20},
                        {"path": "msvc-direct-build.ps1", "mode": "100644", "type": "blob", "sha": drifted_msvc},
                        {"path": "pgrx-build.ps1", "mode": "100644", "type": "blob", "sha": pgrx_blob},
                        {"path": "resolve-matrix.ps1", "mode": "100644", "type": "blob", "sha": resolve_blob},
                    ],
                },
                f"repos/{authority.BUILD}/compare/{h0_sha}...{target_main_sha}": {
                    "status": "ahead", "merge_base_commit": {"sha": h0_sha},
                },
                f"repos/{authority.BUILD}/compare/{merge_commit_sha}...{target_main_sha}": {
                    "status": "ahead", "merge_base_commit": {"sha": merge_commit_sha},
                },
                f"repos/{authority.BUILD}/contents/{manifest_path}?ref={origin_head_sha}": b64_manifest,
                f"repos/{authority.BUILD}/contents/{manifest_path}?ref={merge_commit_sha}": b64_manifest,
            }
            return fco.verify_central_merged_candidate(
                lambda path: routes[path],
                extension=ext, pr_number=pr_num,
                target_main_sha=target_main_sha,
                expected_manifest_blob=ext_blob,
                registered_extensions={ext},
            )

        # Positive: matching extensions/pg_tle tree and scripts/msvc-direct-build.ps1 across PR head, squash merge, target main
        verified = run_case()
        self.assertEqual(verified["mergeCommitSha"], merge_commit_sha)

        # Negative 1: scripts/msvc-direct-build.ps1 drifted at squash merge (inherited parent drift)
        with self.assertRaises(fco.Denied):
            run_case(merge_root_tree=drift_root, target_root_tree=drift_root)

        # Negative 2: scripts/msvc-direct-build.ps1 drifted between merge commit and target main
        with self.assertRaises(fco.Denied):
            run_case(merge_root_tree=root_tree, target_root_tree=drift_root)

    def test_path_a_v2_pgfaceting_roaringbitmap_dependency_parity_and_drift(self):
        """pgfaceting smoke-test executes extensions/roaringbitmap/adapter.ps1; roaringbitmap tree drift must fail closed."""
        fco = authority.fleet_candidate_origin
        ext = "pgfaceting"
        smoke_text = (ROOT / "extensions" / ext / "tests" / "smoke-test.ps1").read_text(encoding="utf-8")
        self.assertIn("roaringbitmap", smoke_text)
        ext_raw = (ROOT / "extensions" / ext / "extension.json").read_bytes()
        ext_doc = json.loads(ext_raw.decode("utf-8"))
        ext_blob = hashlib.sha1(f"blob {len(ext_raw)}\0".encode() + ext_raw).hexdigest()
        upstream_repo = ext_doc["upstream"]["repository"]
        upstream_commit = ext_doc["upstream"]["commit"]
        h0_sha = "1" * 40
        origin_head_sha = "2" * 40
        merge_commit_sha = "4" * 40
        target_main_sha = "5" * 40
        pr_num = 1100
        run_id = 49999999988
        decision_art_id = 16999999981
        origin_art_id = 16999999982
        updates = [{
            "major": None, "oldRef": "v0.1.0", "oldVersion": "0.1.0",
            "ref": ext_doc["upstream"]["ref"], "version": ext_doc["upstream"]["version"],
            "commit": upstream_commit, "notes": f"https://github.com/{upstream_repo}/releases",
            "pinOnly": False, "initialOnly": False,
        }]
        cid = fco._root_candidate_id({"repository": upstream_repo, "updates": updates})
        branch = f"auto-candidate/{ext}/{cid}"
        record = {
            "schemaVersion": 1, "repository": authority.BUILD,
            "repositoryId": fco.APP["buildRepositoryId"],
            "appId": fco.APP["appId"], "botUserId": fco.APP["botUserId"],
            "runId": run_id, "runAttempt": 1, "runSha": h0_sha,
            "decisionArtifactId": decision_art_id,
            "baseSha": h0_sha, "headSha": origin_head_sha, "manifestBlob": ext_blob,
            "decision": {
                "schemaVersion": 1, "extension": ext, "repository": upstream_repo,
                "detectedAt": "2026-12-14T20:00:00Z", "releasePolicy": "manual-only",
                "status": "candidate", "updates": updates,
                "candidateId": cid, "branch": branch,
            },
        }
        origin_art_name = fco.artifact_name(authority.BUILD, record, pr_num)
        owner_user = {"login": "ShutenOishi", "id": 27071164, "type": "User"}
        bot_user = {"login": fco.BOT, "id": fco.APP["botUserId"], "type": "Bot"}
        build_repo = {"id": fco.APP["buildRepositoryId"], "full_name": authority.BUILD}
        root_tree, exts_tree, ext_tree, roaring_tree = "a1" * 20, "a2" * 20, "a3" * 20, "ab" * 20
        scripts_tree, msvc_blob, pgrx_blob, resolve_blob = "a4" * 20, "a5" * 20, "a6" * 20, "a7" * 20
        meta_tree, pg_json_blob, ga_blob = "a8" * 20, "a9" * 20, "aa" * 20
        drift_root, drift_exts, drifted_roaring = "f1" * 20, "f2" * 20, "f3" * 20
        manifest_path = f"extensions/{ext}/extension.json"
        pr_files = [{"filename": manifest_path, "status": "modified", "sha": ext_blob}]
        b64_manifest = {
            "path": manifest_path, "encoding": "base64", "size": len(ext_raw), "sha": ext_blob,
            "content": base64.b64encode(ext_raw).decode(),
        }

        def run_case(*, merge_root_tree=root_tree, target_root_tree=root_tree):
            routes = {
                f"repos/{authority.BUILD}/pulls/{pr_num}": {
                    "number": pr_num, "state": "closed", "merged": True,
                    "merged_at": "2026-12-14T21:00:00Z", "merge_commit_sha": merge_commit_sha,
                    "created_at": "2026-12-14T20:05:00Z",
                    "user": dict(bot_user), "merged_by": dict(owner_user),
                    "performed_via_github_app": {"id": fco.APP["appId"]},
                    "body": f"<!-- pgextwin-candidate:v1:{cid} -->\n{fco.marker(record)}\n",
                    "head": {"ref": branch, "sha": origin_head_sha, "repo": dict(build_repo)},
                    "base": {"ref": "main", "sha": h0_sha, "repo": dict(build_repo)},
                },
                f"repos/{authority.BUILD}/pulls/{pr_num}/files?per_page=100": pr_files,
                f"repos/{authority.BUILD}/actions/runs/{run_id}": {
                    "id": run_id, "event": "schedule", "path": fco.WATCH,
                    "head_branch": "main", "head_sha": h0_sha, "run_attempt": 1,
                    "status": "completed", "conclusion": "success",
                    "created_at": "2026-12-14T20:00:00Z",
                    "repository": dict(build_repo), "head_repository": dict(build_repo),
                },
                f"repos/{authority.BUILD}/actions/runs/{run_id}/attempts/1/jobs?per_page=100": {
                    "total_count": 2,
                    "jobs": [
                        {"name": "readonly-fleet", "run_id": run_id, "run_attempt": 1, "head_sha": h0_sha,
                         "status": "completed", "conclusion": "success", "completed_at": "2026-12-14T20:01:00Z"},
                        {"name": f"propose / Bind fleet candidate {ext}", "run_id": run_id, "run_attempt": 1,
                         "head_sha": h0_sha, "status": "completed", "conclusion": "success",
                         "started_at": "2026-12-14T20:03:00Z", "completed_at": "2026-12-14T20:08:00Z",
                         "steps": [{"name": fco.UPLOAD_STEP, "status": "completed", "conclusion": "success",
                                    "started_at": "2026-12-14T20:06:00Z", "completed_at": "2026-12-14T20:07:00Z"}]},
                    ],
                },
                f"repos/{authority.BUILD}/actions/runs/{run_id}/artifacts?per_page=100": {
                    "total_count": 2,
                    "artifacts": [
                        {"id": decision_art_id, "name": f"candidate-decision-{ext}", "expired": False,
                         "digest": "sha256:" + "c" * 64, "size_in_bytes": 485,
                         "created_at": "2026-12-14T20:02:00Z",
                         "workflow_run": {"id": run_id, "repository_id": fco.APP["buildRepositoryId"],
                                          "head_repository_id": fco.APP["buildRepositoryId"],
                                          "head_branch": "main", "head_sha": h0_sha}},
                        {"id": origin_art_id, "name": origin_art_name, "expired": False,
                         "digest": "sha256:" + "d" * 64, "size_in_bytes": 741,
                         "created_at": "2026-12-14T20:06:30Z",
                         "workflow_run": {"id": run_id, "repository_id": fco.APP["buildRepositoryId"],
                                          "head_repository_id": fco.APP["buildRepositoryId"],
                                          "head_branch": "main", "head_sha": h0_sha}},
                    ],
                },
                f"repos/{authority.BUILD}/commits/{origin_head_sha}": {
                    "sha": origin_head_sha, "parents": [{"sha": h0_sha}],
                    "commit": {"tree": {"sha": root_tree}}, "files": pr_files,
                },
                f"repos/{authority.BUILD}/commits/{merge_commit_sha}": {
                    "sha": merge_commit_sha, "parents": [{"sha": h0_sha}],
                    "commit": {"tree": {"sha": merge_root_tree}}, "files": pr_files,
                },
                f"repos/{authority.BUILD}/commits/{target_main_sha}": {
                    "sha": target_main_sha, "commit": {"tree": {"sha": target_root_tree}},
                },
                f"repos/{authority.BUILD}/git/trees/{root_tree}": {
                    "sha": root_tree, "truncated": False,
                    "tree": [
                        {"path": ".gitattributes", "mode": "100644", "type": "blob", "sha": ga_blob},
                        {"path": "extensions", "mode": "040000", "type": "tree", "sha": exts_tree},
                        {"path": "metadata", "mode": "040000", "type": "tree", "sha": meta_tree},
                        {"path": "scripts", "mode": "040000", "type": "tree", "sha": scripts_tree},
                    ],
                },
                f"repos/{authority.BUILD}/git/trees/{exts_tree}": {
                    "sha": exts_tree, "truncated": False,
                    "tree": [
                        {"path": ext, "mode": "040000", "type": "tree", "sha": ext_tree},
                        {"path": "roaringbitmap", "mode": "040000", "type": "tree", "sha": roaring_tree},
                    ],
                },
                f"repos/{authority.BUILD}/git/trees/{meta_tree}": {
                    "sha": meta_tree, "truncated": False,
                    "tree": [{"path": "postgresql.json", "mode": "100644", "type": "blob", "sha": pg_json_blob}],
                },
                f"repos/{authority.BUILD}/git/trees/{scripts_tree}": {
                    "sha": scripts_tree, "truncated": False,
                    "tree": [
                        {"path": "central-signing-auth.py", "mode": "100644", "type": "blob", "sha": "3e" * 20},
                        {"path": "msvc-direct-build.ps1", "mode": "100644", "type": "blob", "sha": msvc_blob},
                        {"path": "pgrx-build.ps1", "mode": "100644", "type": "blob", "sha": pgrx_blob},
                        {"path": "resolve-matrix.ps1", "mode": "100644", "type": "blob", "sha": resolve_blob},
                    ],
                },
                f"repos/{authority.BUILD}/git/trees/{drift_root}": {
                    "sha": drift_root, "truncated": False,
                    "tree": [
                        {"path": ".gitattributes", "mode": "100644", "type": "blob", "sha": ga_blob},
                        {"path": "extensions", "mode": "040000", "type": "tree", "sha": drift_exts},
                        {"path": "metadata", "mode": "040000", "type": "tree", "sha": meta_tree},
                        {"path": "scripts", "mode": "040000", "type": "tree", "sha": scripts_tree},
                    ],
                },
                f"repos/{authority.BUILD}/git/trees/{drift_exts}": {
                    "sha": drift_exts, "truncated": False,
                    "tree": [
                        {"path": ext, "mode": "040000", "type": "tree", "sha": ext_tree},
                        {"path": "roaringbitmap", "mode": "040000", "type": "tree", "sha": drifted_roaring},
                    ],
                },
                f"repos/{authority.BUILD}/compare/{h0_sha}...{target_main_sha}": {
                    "status": "ahead", "merge_base_commit": {"sha": h0_sha},
                },
                f"repos/{authority.BUILD}/compare/{merge_commit_sha}...{target_main_sha}": {
                    "status": "ahead", "merge_base_commit": {"sha": merge_commit_sha},
                },
                f"repos/{authority.BUILD}/contents/{manifest_path}?ref={origin_head_sha}": b64_manifest,
                f"repos/{authority.BUILD}/contents/{manifest_path}?ref={merge_commit_sha}": b64_manifest,
            }
            return fco.verify_central_merged_candidate(
                lambda path: routes[path],
                extension=ext, pr_number=pr_num,
                target_main_sha=target_main_sha,
                expected_manifest_blob=ext_blob,
                registered_extensions={ext},
            )

        # Positive: matching extensions/pgfaceting AND extensions/roaringbitmap trees pass
        verified = run_case()
        self.assertEqual(verified["mergeCommitSha"], merge_commit_sha)

        # Negative 1: extensions/roaringbitmap drifted at squash merge (even though extensions/pgfaceting is identical)
        with self.assertRaises(fco.Denied):
            run_case(merge_root_tree=drift_root, target_root_tree=drift_root)

        # Negative 2: extensions/roaringbitmap drifted between merge commit and target main
        with self.assertRaises(fco.Denied):
            run_case(merge_root_tree=root_tree, target_root_tree=drift_root)

    def test_path_a_v2_anon_pgrx_cargo_config_and_probe_isolation(self):
        """anon runs cargo pgrx --version only from pinned upstream dir and binds pgrx-build.ps1 + .cargo/rust-toolchain."""
        pgrx_script = (ROOT / "scripts" / "pgrx-build.ps1").read_text(encoding="utf-8")
        invoke_idx = pgrx_script.index("function Invoke-PgrxBuild")
        invoke_body = pgrx_script[invoke_idx:]
        push_idx = invoke_body.index("Push-Location -LiteralPath $UpstreamDir")
        probe_idx = invoke_body.index("cargo pgrx --version")
        self.assertGreater(probe_idx, push_idx,
                           "Invoke-PgrxBuild must probe cargo pgrx --version only after Push-Location $UpstreamDir")

        fco = authority.fleet_candidate_origin
        ext = "anon"
        ext_raw = (ROOT / "extensions" / ext / "extension.json").read_bytes()
        ext_doc = json.loads(ext_raw.decode("utf-8"))
        ext_blob = hashlib.sha1(f"blob {len(ext_raw)}\0".encode() + ext_raw).hexdigest()
        upstream_repo = ext_doc["upstream"]["repository"]
        upstream_commit = ext_doc["upstream"]["commit"]
        h0_sha = "1" * 40
        origin_head_sha = "2" * 40
        merge_commit_sha = "4" * 40
        target_main_sha = "5" * 40
        pr_num = 1101
        run_id = 49999999977
        decision_art_id = 16999999971
        origin_art_id = 16999999972
        updates = [{
            "major": None, "oldRef": "3.0.0", "oldVersion": "3.0.0",
            "ref": ext_doc["upstream"]["ref"], "version": ext_doc["upstream"]["version"],
            "commit": upstream_commit, "notes": f"https://github.com/{upstream_repo}/releases",
            "pinOnly": False, "initialOnly": False,
        }]
        cid = fco._root_candidate_id({"repository": upstream_repo, "updates": updates})
        branch = f"auto-candidate/{ext}/{cid}"
        record = {
            "schemaVersion": 1, "repository": authority.BUILD,
            "repositoryId": fco.APP["buildRepositoryId"],
            "appId": fco.APP["appId"], "botUserId": fco.APP["botUserId"],
            "runId": run_id, "runAttempt": 1, "runSha": h0_sha,
            "decisionArtifactId": decision_art_id,
            "baseSha": h0_sha, "headSha": origin_head_sha, "manifestBlob": ext_blob,
            "decision": {
                "schemaVersion": 1, "extension": ext, "repository": upstream_repo,
                "detectedAt": "2026-12-14T20:00:00Z", "releasePolicy": "manual-only",
                "status": "candidate", "updates": updates,
                "candidateId": cid, "branch": branch,
            },
        }
        origin_art_name = fco.artifact_name(authority.BUILD, record, pr_num)
        owner_user = {"login": "ShutenOishi", "id": 27071164, "type": "User"}
        bot_user = {"login": fco.BOT, "id": fco.APP["botUserId"], "type": "Bot"}
        build_repo = {"id": fco.APP["buildRepositoryId"], "full_name": authority.BUILD}
        root_tree, exts_tree, ext_tree = "a1" * 20, "a2" * 20, "a3" * 20
        scripts_tree, msvc_blob, pgrx_blob, resolve_blob = "a4" * 20, "a5" * 20, "a6" * 20, "a7" * 20
        meta_tree, pg_json_blob, ga_blob = "a8" * 20, "a9" * 20, "aa" * 20
        manifest_path = f"extensions/{ext}/extension.json"
        pr_files = [{"filename": manifest_path, "status": "modified", "sha": ext_blob}]
        b64_manifest = {
            "path": manifest_path, "encoding": "base64", "size": len(ext_raw), "sha": ext_blob,
            "content": base64.b64encode(ext_raw).decode(),
        }

        def run_case(*, target_extra_root=None, target_extra_exts=None, target_pgrx_blob=pgrx_blob):
            t_root = "c1" * 20 if (target_extra_root or target_extra_exts or target_pgrx_blob != pgrx_blob) else root_tree
            t_exts = "c2" * 20 if target_extra_exts else exts_tree
            t_scripts = "c4" * 20 if target_pgrx_blob != pgrx_blob else scripts_tree
            routes = {
                f"repos/{authority.BUILD}/pulls/{pr_num}": {
                    "number": pr_num, "state": "closed", "merged": True,
                    "merged_at": "2026-12-14T21:00:00Z", "merge_commit_sha": merge_commit_sha,
                    "created_at": "2026-12-14T20:05:00Z",
                    "user": dict(bot_user), "merged_by": dict(owner_user),
                    "performed_via_github_app": {"id": fco.APP["appId"]},
                    "body": f"<!-- pgextwin-candidate:v1:{cid} -->\n{fco.marker(record)}\n",
                    "head": {"ref": branch, "sha": origin_head_sha, "repo": dict(build_repo)},
                    "base": {"ref": "main", "sha": h0_sha, "repo": dict(build_repo)},
                },
                f"repos/{authority.BUILD}/pulls/{pr_num}/files?per_page=100": pr_files,
                f"repos/{authority.BUILD}/actions/runs/{run_id}": {
                    "id": run_id, "event": "schedule", "path": fco.WATCH,
                    "head_branch": "main", "head_sha": h0_sha, "run_attempt": 1,
                    "status": "completed", "conclusion": "success",
                    "created_at": "2026-12-14T20:00:00Z",
                    "repository": dict(build_repo), "head_repository": dict(build_repo),
                },
                f"repos/{authority.BUILD}/actions/runs/{run_id}/attempts/1/jobs?per_page=100": {
                    "total_count": 2,
                    "jobs": [
                        {"name": "readonly-fleet", "run_id": run_id, "run_attempt": 1, "head_sha": h0_sha,
                         "status": "completed", "conclusion": "success", "completed_at": "2026-12-14T20:01:00Z"},
                        {"name": f"propose / Bind fleet candidate {ext}", "run_id": run_id, "run_attempt": 1,
                         "head_sha": h0_sha, "status": "completed", "conclusion": "success",
                         "started_at": "2026-12-14T20:03:00Z", "completed_at": "2026-12-14T20:08:00Z",
                         "steps": [{"name": fco.UPLOAD_STEP, "status": "completed", "conclusion": "success",
                                    "started_at": "2026-12-14T20:06:00Z", "completed_at": "2026-12-14T20:07:00Z"}]},
                    ],
                },
                f"repos/{authority.BUILD}/actions/runs/{run_id}/artifacts?per_page=100": {
                    "total_count": 2,
                    "artifacts": [
                        {"id": decision_art_id, "name": f"candidate-decision-{ext}", "expired": False,
                         "digest": "sha256:" + "c" * 64, "size_in_bytes": 485,
                         "created_at": "2026-12-14T20:02:00Z",
                         "workflow_run": {"id": run_id, "repository_id": fco.APP["buildRepositoryId"],
                                          "head_repository_id": fco.APP["buildRepositoryId"],
                                          "head_branch": "main", "head_sha": h0_sha}},
                        {"id": origin_art_id, "name": origin_art_name, "expired": False,
                         "digest": "sha256:" + "d" * 64, "size_in_bytes": 741,
                         "created_at": "2026-12-14T20:06:30Z",
                         "workflow_run": {"id": run_id, "repository_id": fco.APP["buildRepositoryId"],
                                          "head_repository_id": fco.APP["buildRepositoryId"],
                                          "head_branch": "main", "head_sha": h0_sha}},
                    ],
                },
                f"repos/{authority.BUILD}/commits/{origin_head_sha}": {
                    "sha": origin_head_sha, "parents": [{"sha": h0_sha}],
                    "commit": {"tree": {"sha": root_tree}}, "files": pr_files,
                },
                f"repos/{authority.BUILD}/commits/{merge_commit_sha}": {
                    "sha": merge_commit_sha, "parents": [{"sha": h0_sha}],
                    "commit": {"tree": {"sha": root_tree}}, "files": pr_files,
                },
                f"repos/{authority.BUILD}/commits/{target_main_sha}": {
                    "sha": target_main_sha, "commit": {"tree": {"sha": t_root}},
                },
                f"repos/{authority.BUILD}/git/trees/{root_tree}": {
                    "sha": root_tree, "truncated": False,
                    "tree": [
                        {"path": ".gitattributes", "mode": "100644", "type": "blob", "sha": ga_blob},
                        {"path": "extensions", "mode": "040000", "type": "tree", "sha": exts_tree},
                        {"path": "metadata", "mode": "040000", "type": "tree", "sha": meta_tree},
                        {"path": "scripts", "mode": "040000", "type": "tree", "sha": scripts_tree},
                    ],
                },
                f"repos/{authority.BUILD}/git/trees/{exts_tree}": {
                    "sha": exts_tree, "truncated": False,
                    "tree": [{"path": ext, "mode": "040000", "type": "tree", "sha": ext_tree}],
                },
                f"repos/{authority.BUILD}/git/trees/{meta_tree}": {
                    "sha": meta_tree, "truncated": False,
                    "tree": [{"path": "postgresql.json", "mode": "100644", "type": "blob", "sha": pg_json_blob}],
                },
                f"repos/{authority.BUILD}/git/trees/{scripts_tree}": {
                    "sha": scripts_tree, "truncated": False,
                    "tree": [
                        {"path": "central-signing-auth.py", "mode": "100644", "type": "blob", "sha": "3e" * 20},
                        {"path": "msvc-direct-build.ps1", "mode": "100644", "type": "blob", "sha": msvc_blob},
                        {"path": "pgrx-build.ps1", "mode": "100644", "type": "blob", "sha": pgrx_blob},
                        {"path": "resolve-matrix.ps1", "mode": "100644", "type": "blob", "sha": resolve_blob},
                    ],
                },
                f"repos/{authority.BUILD}/compare/{h0_sha}...{target_main_sha}": {
                    "status": "ahead", "merge_base_commit": {"sha": h0_sha},
                },
                f"repos/{authority.BUILD}/compare/{merge_commit_sha}...{target_main_sha}": {
                    "status": "ahead", "merge_base_commit": {"sha": merge_commit_sha},
                },
                f"repos/{authority.BUILD}/contents/{manifest_path}?ref={origin_head_sha}": b64_manifest,
                f"repos/{authority.BUILD}/contents/{manifest_path}?ref={merge_commit_sha}": b64_manifest,
            }
            if t_root != root_tree:
                routes[f"repos/{authority.BUILD}/git/trees/{t_root}"] = {
                    "sha": t_root, "truncated": False,
                    "tree": [
                        {"path": ".gitattributes", "mode": "100644", "type": "blob", "sha": ga_blob},
                        {"path": "extensions", "mode": "040000", "type": "tree", "sha": t_exts},
                        {"path": "metadata", "mode": "040000", "type": "tree", "sha": meta_tree},
                        {"path": "scripts", "mode": "040000", "type": "tree", "sha": t_scripts},
                        *(target_extra_root or []),
                    ],
                }
            if t_exts != exts_tree:
                routes[f"repos/{authority.BUILD}/git/trees/{t_exts}"] = {
                    "sha": t_exts, "truncated": False,
                    "tree": [
                        {"path": ext, "mode": "040000", "type": "tree", "sha": ext_tree},
                        *(target_extra_exts or []),
                    ],
                }
            if t_scripts != scripts_tree:
                routes[f"repos/{authority.BUILD}/git/trees/{t_scripts}"] = {
                    "sha": t_scripts, "truncated": False,
                    "tree": [
                        {"path": "central-signing-auth.py", "mode": "100644", "type": "blob", "sha": "3e" * 20},
                        {"path": "msvc-direct-build.ps1", "mode": "100644", "type": "blob", "sha": msvc_blob},
                        {"path": "pgrx-build.ps1", "mode": "100644", "type": "blob", "sha": target_pgrx_blob},
                        {"path": "resolve-matrix.ps1", "mode": "100644", "type": "blob", "sha": resolve_blob},
                    ],
                }
            return fco.verify_central_merged_candidate(
                lambda path: routes[path],
                extension=ext, pr_number=pr_num,
                target_main_sha=target_main_sha,
                expected_manifest_blob=ext_blob,
                registered_extensions={ext},
            )

        # Positive
        self.assertEqual(run_case()["mergeCommitSha"], merge_commit_sha)
        # Negative 1: target-main adds .cargo/ (e.g. .cargo/config.toml)
        with self.assertRaises(fco.Denied):
            run_case(target_extra_root=[{"path": ".cargo", "mode": "040000", "type": "tree", "sha": "99" * 20}])
        # Negative 2: target-main adds extensions/.cargo/
        with self.assertRaises(fco.Denied):
            run_case(target_extra_exts=[{"path": ".cargo", "mode": "040000", "type": "tree", "sha": "98" * 20}])
        # Negative 3: target-main adds rust-toolchain.toml
        with self.assertRaises(fco.Denied):
            run_case(target_extra_root=[{"path": "rust-toolchain.toml", "mode": "100644", "type": "blob", "sha": "97" * 20}])
        # Negative 4: target-main drifts scripts/pgrx-build.ps1
        with self.assertRaises(fco.Denied):
            run_case(target_pgrx_blob="96" * 20)

if __name__ == "__main__":
    unittest.main()
