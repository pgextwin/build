#!/usr/bin/env python3
import contextlib
import importlib.util
import io
import json
import os
import sys
from pathlib import Path
import tempfile
import unittest
from urllib.error import HTTPError
from unittest.mock import patch
from publication_policy_fixtures import manual_policy
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
spec = importlib.util.spec_from_file_location("probe", ROOT / "scripts/probe-publisher-app.py")
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)

class ProofTests(unittest.TestCase):
    def exercise(self, bad=None, event="workflow_dispatch", extra_member=False,
                 release_policy="manual-only", use_frozen_fleet=False, failed_stage=None,
                 failed_http=None, revocation="verified"):
        fleet = {"schemaVersion": 1, "scheduleUtc": "0 * * * *",
                 "releasePolicy": release_policy, "entries": [
            {"repository": "pgextwin/plpgsql_check", "mode": "BUILD",
             "candidateEnabled": True, "scheduleUtc": "0 * * * *",
             "releasePolicy": release_policy, "reason": "Central publication enabled"}]}
        if extra_member:
            fleet["entries"].append({
                **fleet["entries"][0], "repository": "pgextwin/second_extension"})
        if use_frozen_fleet:
            fleet = manual_policy("automation-fleet.json")
        fleet["releasePolicy"] = release_policy
        for row in fleet["entries"]:
            row["releasePolicy"] = release_policy
            if row["repository"] == "pgextwin/plpgsql_check":
                row["reason"] = "not armed" if bad == "unarmed" else "Central publication enabled"
        if bad == "mixed-fleet":
            fleet["entries"][0]["releasePolicy"] = "unsupported"
        if bad in ("fleet-central-row", "fleet-central-row-no-p5"):
            fleet["entries"].append({**fleet["entries"][0],
                "repository":"pgextwin/build", "reason":"Central Publisher enabled"})
        calls = []
        revoked = False
        selected_repository = None
        token_requests = []
        def api(method, path, token, body=None):
            nonlocal revoked, selected_repository
            calls.append((method, path))
            if path == "/app":
                return {"id": 5451798 if bad != "identity" else 15368, "slug": "pgextwin-publisher"}
            if path == "/app/installations/174720074":
                return {"id":174720074,"app_id":5451798,"account":{"login":"pgextwin"},
                    "repository_selection":"all","permissions":{"contents":"write","metadata":"read"}}
            if path.endswith("/access_tokens"):
                from datetime import datetime, timezone, timedelta
                token_requests.append(body)
                if bad == "mint":
                    raise ValueError("synthetic-private-token-never-print")
                revoked = False
                selected_repository = "pgextwin/" + body["repositories"][0]
                return {"token":"synthetic-private-token-never-print","repository_selection":"selected",
                    "permissions":{"contents":"write","metadata":"read"},
                    "expires_at":(datetime.now(timezone.utc)+timedelta(minutes=30)).isoformat().replace("+00:00", "Z")}
            if path.startswith("/installation/repositories"):
                if revoked:
                    raise HTTPError("https://api.github.com",
                                    403 if bad in ("revocation-403", "write-and-revocation") else 401,
                                    "revoked", {}, None)
                inventory = "pgextwin/other" if bad == "wrong-repository" else selected_repository
                return {"total_count": 2 if bad == "scope" else 1,
                        "repositories":[{"full_name":inventory,
                                         "archived":bad=="archived"}]}
            if path.endswith("/git/blobs"):
                if bad in ("write", "write-and-revocation"):
                    raise ValueError("synthetic-private-token-never-print")
                if bad == "write-http":
                    raise HTTPError("https://api.github.com/synthetic-private-token", 403,
                                    "synthetic-private-token", {}, None)
                if bad == "wrong-blob":
                    return {"sha":"0"*40}
                import base64, hashlib
                data=base64.b64decode(body["content"])
                return {"sha":hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()}
            if path == "/installation/token":
                revoked = True
                return {}
            raise AssertionError(path)
        env={"GITHUB_REPOSITORY":"pgextwin/build","GITHUB_REF":"refs/heads/main",
            "GITHUB_EVENT_NAME":event,"PUBLISHER_APP_ID":"5451798",
            "PUBLISHER_INSTALLATION_ID":"174720074","PUBLISHER_PRIVATE_KEY":"synthetic-key"}
        with tempfile.TemporaryDirectory() as tmp:
            previous=os.getcwd()
            try:
                os.chdir(tmp)
                Path("metadata").mkdir()
                fleet_json = json.dumps(fleet)
                if bad == "fleet-duplicate-key":
                    fleet_json = '{"schemaVersion":1,' + fleet_json[1:]
                Path("metadata/automation-fleet.json").write_text(fleet_json)
                pilot_policy = p.unattended.with_explicit_merge_identities(
                    manual_policy("unattended-publication.json"))
                if release_policy == "automatic-signed-schedule":
                    pilot_policy["mode"] = "UNATTENDED"
                    pilot_policy["controls"] = dict.fromkeys(pilot_policy["controls"], True)
                if bad == "pilot": pilot_policy["pilotRepository"] = "pgextwin/unknown_pilot"
                if bad == "schema": pilot_policy["schemaVersion"] = 3
                if bad == "mode": pilot_policy["mode"] = "UNKNOWN"
                if bad == "actor": pilot_policy["candidateMergeIdentity"]["actors"] = ["other-operator"]
                if bad == "identity-control": pilot_policy["controls"]["requireTrustedCandidateMergeIdentity"] = False
                Path("metadata/unattended-publication.json").write_text(json.dumps(pilot_policy))
                central = {"schemaVersion": 1, "repository": "pgextwin/build", "enabled": True,
                           "reason": "Central Publisher enabled"}
                if bad == "central-disabled": central["enabled"] = False
                if bad == "central-other-repo": central["repository"] = "pgextwin/other"
                if bad == "central-extra": central["unexpected"] = True
                if bad not in ("central-missing", "fleet-central-row-no-p5"):
                    central_json = json.dumps(central)
                    if bad == "central-duplicate-key":
                        central_json = '{"enabled":true,' + central_json[1:]
                    Path("metadata/central-publisher.json").write_text(central_json)
                output=io.StringIO()
                with patch.dict(os.environ,env), patch.object(p,"jwt",return_value="synthetic-jwt"), patch.object(p,"api",side_effect=api), contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                    if bad or event not in ("workflow_dispatch", "schedule", "push"):
                        with self.assertRaises((ValueError, OSError)): p.run()
                    else: p.run()
                if not bad and event in ("workflow_dispatch","schedule","push"):
                    report=json.loads(Path("publisher-app-proof.json").read_text())
                    self.assertIs(report["publicationAuthorized"],False)
                    self.assertEqual(report["checkedRepositoryCount"], 1)
                    self.assertEqual([row["repository"] for row in report["repositories"]],
                                     ["pgextwin/build"])
                    self.assertTrue(all(row["tokenRevoked"] and row["revocationStatus"] == "verified"
                                        for row in report["repositories"]))
                    self.assertTrue(all("failureStage" not in row and "httpStatus" not in row
                                        for row in report["repositories"]))
                if failed_stage:
                    report=json.loads(Path("publisher-app-proof.json").read_text())
                    self.assertIs(report["publicationAuthorized"], False)
                    row, = report["repositories"]
                    self.assertEqual(row["status"], "DENY")
                    self.assertIs(row["tokenRevoked"], False)
                    self.assertEqual(row["failureStage"], failed_stage)
                    self.assertEqual(row.get("httpStatus"), failed_http)
                    self.assertEqual(row["revocationStatus"], revocation)
                self.assertNotIn("synthetic-private-token", output.getvalue())
                self.assertNotIn("synthetic-key", output.getvalue())
            finally: os.chdir(previous)
        self.assertTrue(all(body == {"repositories": ["build"],
            "permissions": {"contents": "write", "metadata": "read"}}
            for body in token_requests))
        self.assertFalse(any(path.startswith("/repos/") and path != "/repos/pgextwin/build/git/blobs"
                             for _, path in calls))
        return calls

    def test_live_shape_fixture_and_future_membership(self):
        calls=self.exercise()
        self.assertIn(("POST","/repos/pgextwin/build/git/blobs"), calls)
        self.assertIn(("DELETE","/installation/token"), calls)
        self.assertFalse(any("/releases" in path or "/refs" in path for _,path in calls))

    def test_automatic_fleet_policy_preserves_nonpublishing_proof(self):
        for event in ("push","schedule","workflow_dispatch"):
            with self.subTest(event=event):
                calls=self.exercise(event=event,extra_member=event!="workflow_dispatch",
                                    release_policy="automatic-signed-schedule")
                self.assertEqual(sum(method=="POST" and path.endswith("/access_tokens")
                                     for method,path in calls),1)
                self.assertFalse(any("/releases" in path or "/refs" in path for _,path in calls))
                self.assertEqual(calls[-2:],[("DELETE","/installation/token"),
                    ("GET","/installation/repositories?per_page=100")])

    def test_protected_policy_denials_bypass_neither_app_nor_scope_gates(self):
        for bad in ("central-missing", "central-disabled", "central-other-repo",
                    "central-extra", "central-duplicate-key", "unarmed", "mixed-fleet",
                    "fleet-duplicate-key", "fleet-central-row", "fleet-central-row-no-p5"):
            for event in ("push", "workflow_dispatch"):
                with self.subTest(bad=bad, event=event):
                    self.assertEqual(self.exercise(bad=bad, event=event), [])

    def test_live_token_revocation_is_confirmed(self):
        calls=self.exercise()
        self.assertEqual(calls[-2:],[
            ("DELETE","/installation/token"),
            ("GET","/installation/repositories?per_page=100")])

    def test_unconfirmed_revocation_is_rejected(self):
        calls=self.exercise("revocation-403")
        self.assertIn(("DELETE","/installation/token"),calls)

    def test_protected_events_probe_only_the_central_repository(self):
        for event in ("push", "schedule", "workflow_dispatch"):
            with self.subTest(event=event):
                calls=self.exercise(event=event,extra_member=True)
                self.assertEqual([path for method,path in calls if
                    method=="POST" and path.endswith("/git/blobs")],
                    ["/repos/pgextwin/build/git/blobs"])
                self.assertEqual(sum(1 for method,path in calls
                    if method=="POST" and path.endswith("/access_tokens")),1)
                self.assertEqual(calls[-2:],[
                    ("DELETE","/installation/token"),
                    ("GET","/installation/repositories?per_page=100")])

    def test_auto_proof_fails_closed_for_unregistered_pilot_or_bad_event(self):
        for event,bad in (("schedule","pilot"),("pull_request",None)):
            with self.subTest(event=event,bad=bad):
                calls=self.exercise(bad=bad, event=event)
                self.assertFalse(any(method=="POST" for method,path in calls))

    def test_explicit_policy_uses_shared_validation_before_scoped_proof(self):
        for event in ("push", "schedule"):
            for release_policy in ("manual-only", "automatic-signed-schedule"):
                with self.subTest(event=event, release_policy=release_policy):
                    calls = self.exercise(event=event, use_frozen_fleet=True, release_policy=release_policy)
                    self.assertEqual([path for method, path in calls
                                      if method == "POST" and path.endswith("/git/blobs")],
                                     ["/repos/pgextwin/build/git/blobs"])
                    self.assertEqual(calls[-2:], [("DELETE", "/installation/token"),
                        ("GET", "/installation/repositories?per_page=100")])

    def test_unknown_explicit_policy_is_denied_before_key_or_app_use(self):
        for bad in ("schema", "mode", "actor", "identity-control"):
            with self.subTest(bad=bad):
                calls = self.exercise(bad=bad, event="push", use_frozen_fleet=True,
                                      release_policy="automatic-signed-schedule")
                self.assertEqual(calls, [])

    def test_wrong_identity_never_mints(self):
        self.assertFalse(any(path.endswith("/access_tokens") for _,path in self.exercise("identity")))
    def test_expanded_scope_rejected_and_revoked(self):
        for fault in ("scope", "wrong-repository"):
            with self.subTest(fault=fault):
                calls=self.exercise(fault)
                self.assertIn(("DELETE","/installation/token"),calls)
                self.assertFalse(any(path.endswith("/git/blobs") for _,path in calls))
    def test_denials_report_only_fixed_stages_and_safe_numeric_http_status(self):
        for bad, stage, status, revocation in (
            ("scope", "SCOPED_TOKEN_ADMISSION", None, "verified"),
            ("write", "GIT_BLOB_WRITE", None, "verified"),
            ("write-http", "GIT_BLOB_WRITE", 403, "verified"),
            ("write-and-revocation", "GIT_BLOB_WRITE", None, "not_verified"),
            ("wrong-blob", "GIT_BLOB_PROOF", None, "verified"),
            ("revocation-403", "TOKEN_REVOCATION", None, "not_verified"),
        ):
            with self.subTest(stage=stage, bad=bad):
                calls=self.exercise(bad, failed_stage=stage, failed_http=status,
                                    revocation=revocation)
                self.assertEqual(calls[-2:], [("DELETE", "/installation/token"),
                                             ("GET", "/installation/repositories?per_page=100")])

    def test_no_token_never_reports_attempted_revocation(self):
        calls=self.exercise("mint", failed_stage="SCOPED_TOKEN_ADMISSION",
                            revocation="not_attempted")
        self.assertNotIn(("DELETE", "/installation/token"), calls)
        self.assertFalse(any(path.endswith("/git/blobs") for _, path in calls))

    def test_archived_target_denies_without_blob_attempt_and_revokes(self):
        calls=self.exercise("archived", event="push", use_frozen_fleet=True,
                            release_policy="automatic-signed-schedule",
                            failed_stage="REPOSITORY_ARCHIVED")
        self.assertFalse(any(path.endswith("/git/blobs") for _, path in calls))
        self.assertEqual(calls[-2:], [("DELETE", "/installation/token"),
                                     ("GET", "/installation/repositories?per_page=100")])
if __name__=="__main__": unittest.main()
