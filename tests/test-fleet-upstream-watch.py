#!/usr/bin/env python3
"""Offline hostile tests for scheduled 17-extension read-only detection."""
import base64
import importlib.util
import io
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase, main
from unittest.mock import patch
from urllib.error import HTTPError

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from update_watch_lib import WatchError
spec = importlib.util.spec_from_file_location("fleet_watch", ROOT / "scripts/fleet-upstream-watch.py")
w = importlib.util.module_from_spec(spec)
spec.loader.exec_module(w)
replay_spec = importlib.util.spec_from_file_location(
    "fleet_replay", ROOT / "scripts/verify-scheduled-fleet-candidate.py")
replay = importlib.util.module_from_spec(replay_spec)
replay_spec.loader.exec_module(replay)
direct_spec = importlib.util.spec_from_file_location("fleet_candidate", ROOT / "scripts/fleet-candidate.py")
direct = importlib.util.module_from_spec(direct_spec)
direct_spec.loader.exec_module(direct)
sha = "a" * 40


def encoded(value):
    return {"encoding":"base64", "content":base64.b64encode(json.dumps(value).encode()).decode()}


def fixture(url):
    if url.endswith("/branches/main"):
        return {"protected":True, "commit":{"sha":sha}}
    if url == w.BASE + w.BUILD + "/git/trees/" + sha + "?recursive=1":
        return {"truncated": False, "tree": []}
    if url.endswith("/contents/config/extension.json?ref=" + sha):
        return encoded({"name":"pgtap", "upstream":{"repository":"theory/pgtap",
                           "ref":"v1.3.4","version":"1.3.4","commit":"b"*40},
                        "postgresql":{"majors":[14,15,16,17,18]}})
    if url.endswith("/contents/config/update-watch.json?ref=" + sha):
        return encoded({"schemaVersion":1,"source":"github","repository":"theory/pgtap",
                        "strategy":"github-releases","prereleases":False,
                        "stableTagPattern":r"^v(?P<version>[0-9]+\.[0-9]+\.[0-9]+)$"})
    if url.endswith("/releases?per_page=100"):
        return [{"tag_name":"v1.3.4","draft":False,"prerelease":False}]
    raise WatchError("unmocked endpoint")


class ReadonlyFleet(TestCase):
    def test_real_central_policy_and_all_17_entries(self):
        policy=json.loads((ROOT / "metadata/automation-fleet.json").read_text())
        names=w.fleet.validate(policy)
        self.assertEqual(len(names),len(policy["entries"]))
        self.assertGreater(len(names),0)
        self.assertTrue(all("pgextwin/" in n and names[n]["mode"]=="BUILD" for n in names))

    def test_no_update_or_publication(self):
        row=w.snapshot("pgextwin/pgtap", {"mode":"BUILD","strategy":"github-releases"},fixture)
        self.assertEqual(row["mainSha"],sha)
        self.assertEqual(row["status"],"up-to-date")
        self.assertEqual(row["updates"],[])

    def test_scan_uses_central_manifest_and_falls_back_only_when_absent(self):
        central, legacy = "pgextwin/pg_profile", "pgextwin/pgtap"
        legacy_sha = "b" * 40
        manifest_path = "extensions/pg_profile/extension.json"
        policy = json.loads((ROOT / "metadata/automation-fleet.json").read_text())
        policy["entries"] = [entry for entry in policy["entries"]
                             if entry["repository"] in (central, legacy)]
        manifest = json.loads((ROOT / manifest_path).read_text())
        upstream = manifest["upstream"]

        def respond(url):
            if url == w.BASE + w.BUILD + "/git/trees/" + sha + "?recursive=1":
                return {"truncated": False, "tree": [
                    {"path": manifest_path, "type": "blob", "mode": "100644"},
                    {"path": "extensions/pgtap/adapter.ps1", "type": "blob", "mode": "100644"},
                ]}
            if url == w.BASE + w.BUILD + "/branches/main":
                return fixture(url)
            if url == w.BASE + w.BUILD + f"/contents/{manifest_path}?ref={sha}":
                return encoded(manifest)
            if url == w.BASE + legacy + "/branches/main":
                return {"protected": True, "commit": {"sha": legacy_sha}}
            if url.startswith(w.BASE + legacy + "/contents/"):
                return fixture(url.removesuffix(legacy_sha) + sha)
            if url == w.BASE + upstream["repository"] + "/releases?per_page=100":
                return [{"tag_name": upstream["ref"], "draft": False, "prerelease": False}]
            if url == w.BASE + "theory/pgtap/releases?per_page=100":
                return fixture(url)
            self.fail("Unexpected API request " + url)

        report = w.scan(policy, respond)
        rows = {row["repository"]: row for row in report["extensions"]}
        self.assertEqual(report["updatesDetected"], 0)
        self.assertEqual(report["indeterminate"], 0)
        self.assertEqual((rows[central]["manifestRepository"], rows[central]["mainSha"]), (w.BUILD, sha))
        self.assertEqual((rows[legacy]["manifestRepository"], rows[legacy]["mainSha"]), (legacy, legacy_sha))

        del manifest["watch"]
        report = w.scan(policy, respond)
        self.assertEqual(report["indeterminate"], 1)
        row = next(row for row in report["extensions"] if row["repository"] == central)
        self.assertEqual(row["status"], "INDETERMINATE")

    def test_pinned_watch_fallback_in_scan_and_replay(self):
        repository = "pgextwin/pgtap"
        entry = {"mode": "BUILD", "strategy": "github-releases"}
        extension_url = w.BASE + repository + "/contents/config/extension.json?ref=" + sha
        legacy_url = w.BASE + repository + "/contents/config/update-watch.json?ref=" + sha
        extension = json.loads(base64.b64decode(fixture(extension_url)["content"]))
        legacy = json.loads(base64.b64decode(fixture(legacy_url)["content"]))
        section = {k: v for k, v in legacy.items() if k not in {"repository", "schemaVersion"}}

        def respond(url):
            if url == extension_url:
                return encoded({**extension, "watch": embedded})
            if url == legacy_url:
                if status != 200:
                    raise HTTPError(url, status, "fixture", None, None)
                return encoded(legacy_payload)
            return fixture(url)

        def open_response(request, timeout):
            response = io.BytesIO(json.dumps(respond(request.full_url)).encode())
            response.status = 200
            return response

        for status, legacy_payload, embedded, valid in (
            (404, None, section, True),
            (200, legacy, {"unexpected": True}, True),
            (200, None, section, False),
            (403, None, section, False),
            (503, None, section, False),
        ):
            with self.subTest(status=status, payload=legacy_payload):
                with patch("update_watch_lib.urlopen", side_effect=open_response), \
                     patch.object(replay, "build_opener") as opener:
                    opener.return_value.open.side_effect = open_response
                    for fetch in (w.github_get_json, lambda url: replay.api(url, "fixture")):
                        if valid:
                            row = w.snapshot(repository, entry, fetch)
                            self.assertEqual((row["mainSha"], row["status"]), (sha, "up-to-date"))
                        else:
                            with self.assertRaises((WatchError, replay.Denied)):
                                w.snapshot(repository, entry, fetch)

    def test_failure_is_never_no_change_or_release_permission(self):
        def bad(url):
            if url.endswith("/branches/main"):
                return {"protected":False,"commit":{"sha":sha}}
            return fixture(url)
        with self.assertRaises(WatchError):
            w.snapshot("pgextwin/pgtap",{"mode":"BUILD","strategy":"github-releases"},bad)
        with self.assertRaises(WatchError):
            w.scan({"schemaVersion":1,"entries":[]},fixture)

    def test_tc08_api_outage_is_indeterminate_and_stops_candidate_selection(self):
        policy_path = ROOT / "metadata/automation-fleet.json"
        registry = json.loads(policy_path.read_text())
        repository = "pgextwin/pgtap"
        snapshot = w.snapshot

        def scoped_snapshot(repo, entry, fetch, **kwargs):
            if repo == repository:
                return snapshot(repo, entry, fetch, **kwargs)
            return {"repository": repo, "mainSha": sha, "status": "up-to-date", "updates": []}

        for endpoint in ("/releases?per_page=100", f"/{repository}/branches/main"):
            def outage(url):
                if url.endswith(endpoint):
                    raise WatchError("fixture GitHub API outage")
                return fixture(url)

            with self.subTest(endpoint=endpoint), patch.object(w, "snapshot", scoped_snapshot):
                report = w.scan(registry, outage)
                row = next(row for row in report["extensions"] if row["repository"] == repository)
                self.assertEqual(row["status"], "INDETERMINATE")
                self.assertEqual(report["indeterminate"], 1)
                self.assertEqual(report["updatesDetected"], 0)
                self.assertEqual(report["publication"], "DENY")
                self.assertIs(report["candidatePrCreated"], False)
                with TemporaryDirectory() as tmp:
                    output, summary = Path(tmp) / "report.json", Path(tmp) / "summary.md"
                    argv = ["fleet-upstream-watch.py", "--policy", str(policy_path),
                            "--output", str(output), "--summary", str(summary)]
                    with patch.object(sys, "argv", argv), patch.dict("os.environ", {"GH_TOKEN": "fixture"}), \
                         patch.object(w, "github_get_json", side_effect=lambda url, token: outage(url)):
                        self.assertEqual(w.main(), 2)
                    snapshot_report = json.loads(output.read_text())
                    self.assertEqual(snapshot_report["extensions"], report["extensions"])
                    self.assertEqual(snapshot_report["indeterminate"], 1)
                with patch.object(direct, "execution_mode", return_value="ENFORCE"), \
                     patch.object(direct.receipt, "api") as api, \
                     patch.object(direct.candidate, "execute") as execute:
                    with self.assertRaisesRegex(direct.receipt.Denied, "indeterminate fleet scan"):
                        direct.select(snapshot_report, (None, None, None, registry))
                    api.assert_not_called()
                    execute.assert_not_called()

    def test_main_moves_and_bad_config_denied(self):
        calls=[0]
        def moved(url):
            if url.endswith("/branches/main"):
                calls[0]+=1
                if calls[0]>1:
                    return {"protected":True,"commit":{"sha":"c"*40}}
            return fixture(url)
        with self.assertRaises(WatchError):
            w.snapshot("pgextwin/pgtap",{"mode":"BUILD","strategy":"github-releases"},moved)
        def invalid(url):
            if "config/extension.json" in url:
                return {"encoding":"utf-8","content":"{}"}
            return fixture(url)
        with self.assertRaises(WatchError):
            w.snapshot("pgextwin/pgtap",{"mode":"BUILD","strategy":"github-releases"},invalid)

    def test_transient_upstream_failure_bounded_recovery(self):
        error = WatchError("upstream query failed: HTTP Error 503: Service Unavailable")
        self.assertTrue(w.transient_upstream_error(error))
        self.assertEqual(w.safe_failure_code(error), "UPSTREAM_HTTP_503")
        self.assertTrue(w.transient_upstream_error(
            WatchError("upstream query failed: timed out")))
        self.assertFalse(w.transient_upstream_error(
            WatchError("upstream query failed: HTTP Error 403: Forbidden")))
        self.assertFalse(w.transient_upstream_error(
            WatchError("unprotected or unverifiable upstream manifest main")))
        self.assertEqual(w.safe_failure_code(
            WatchError("upstream response must be a JSON array")),
            "UPSTREAM_INVALID_RESPONSE")
        seen = [0]
        sleeps = []
        def once(url):
            if url.endswith("/releases?per_page=100"):
                seen[0] += 1
                if seen[0] == 1:
                    raise error
            return fixture(url)
        row = w.bounded_snapshot("pgextwin/pgtap",
                                 {"mode":"BUILD","strategy":"github-releases"},
                                 once, pause=lambda seconds: sleeps.append(seconds))
        self.assertEqual(row["status"], "up-to-date")
        self.assertEqual(seen, [2])
        self.assertEqual(sleeps, [2])

    def test_persistent_or_nontransient_error_denied_no_success(self):
        attempts = [0]
        def persistent(url):
            if url.endswith("/releases?per_page=100"):
                attempts[0] += 1
                raise WatchError("upstream query failed: HTTP Error 504: Gateway Timeout")
            return fixture(url)
        with self.assertRaises(WatchError):
            w.bounded_snapshot("pgextwin/pgtap",
                               {"mode":"BUILD","strategy":"github-releases"},
                               persistent, pause=lambda seconds: None)
        self.assertEqual(attempts, [2])
        self.assertEqual(w.safe_failure_code(
            WatchError("upstream query failed: HTTP Error 504: Gateway Timeout")),
            "UPSTREAM_HTTP_504")
        attempts[0] = 0
        def no_retry(url):
            if url.endswith("/releases?per_page=100"):
                attempts[0] += 1
                raise WatchError("upstream query failed: HTTP Error 403: Forbidden")
            return fixture(url)
        with self.assertRaises(WatchError):
            w.bounded_snapshot("pgextwin/pgtap",
                               {"mode":"BUILD","strategy":"github-releases"},
                               no_retry, pause=lambda seconds: None)
        self.assertEqual(attempts, [1])
        # Reject trust or source drift without retry: retries must never
        # turn a changed/unprotected manifest into a successful audit.
        self.assertEqual(w.safe_failure_code(WatchError(
            "protected extension main changed during audit")),
            "PROTECTED_MAIN_DRIFT")

    def test_readonly_force_push_cannot_be_reported_as_schedule(self):
        report={"extensions": [], "updatesDetected": 0, "indeterminate": 0}
        push_summary=w.markdown(report, observation_event="push")
        scheduled_summary=w.markdown(report, observation_event="schedule")
        self.assertIn("Observed trigger: push (push is NOT genuine schedule acceptance).", push_summary)
        self.assertIn("Observed trigger: schedule", scheduled_summary)
        self.assertIn("PUBLISH=DENY", push_summary)
        self.assertIn("PUBLISH=DENY", scheduled_summary)

    def test_protected_push_live_smoke_cannot_replace_genuine_schedule(self):
        workflow = (ROOT / ".github/workflows/fleet-upstream-watch.yml").read_text()
        self.assertIn('cron: "7 * * * *"', workflow)
        self.assertIn("  push:\n    branches: [main]\n    paths:\n", workflow)
        # Only the fleet scanner and its trusted sources may initiate this
        # extra read-only run. Extension manifest pushes and arbitrary PRs
        # must not generate another cross-repository 17-fleet scan.
        for path in (
            ".github/workflows/fleet-upstream-watch.yml",
            "scripts/fleet-upstream-watch.py",
            "scripts/update_watch_lib.py",
            "scripts/fleet-control.py",
            "metadata/automation-fleet.json",
        ):
            self.assertIn('      - "' + path + '"', workflow)
        self.assertNotIn("pull_request_target:", workflow)
        self.assertNotIn("pull_request:\n", workflow)
        # A successful code-change push is never the authentic central
        # schedule proof needed before a local :30 candidate can start.
        verifier = (ROOT / "scripts/verify-scheduled-fleet-candidate.py").read_text()
        self.assertIn('run.get("event") == "schedule"', verifier)
        self.assertIn('run.get("run_attempt") == 1', verifier)
        self.assertIn('report.get("indeterminate") == 0', verifier)
        self.assertIn('report.get("publication") == "DENY"', verifier)

    def test_schedule_is_read_only_and_owner_gates_unchanged(self):
        y=(ROOT/".github/workflows/fleet-upstream-watch.yml").read_text()
        self.assertIn('cron: "7 * * * *"',y)
        self.assertIn("permissions:\n  contents: read",y)
        for forbidden in ("issues: write","contents: write","pull-requests: write",
                          "gh pr create","gh release","pull_request_target:"):
            self.assertNotIn(forbidden,y)
        # The only secret reference is the named mapping on the reusable call.
        # test-fleet-candidate.py checks its location in candidate-preparation.
        allowed_secret = "      fleet_candidate_app_private_key: ${{ secrets.fleet_candidate_app_private_key }}\n"
        self.assertNotIn("secrets.", y.replace(allowed_secret, "", 1))
        self.assertIn("if: always()",y)
        self.assertIn("GH_TOKEN: ${{ github.token }}",y)
        self.assertIn("candidatePrCreated", (ROOT/"scripts/fleet-upstream-watch.py").read_text())


    def test_single_offpeak_schedule_keeps_strict_admission(self):
        workflow = (ROOT / ".github/workflows/fleet-upstream-watch.yml").read_text()
        self.assertNotIn('    - cron: "0 * * * *"', workflow)
        self.assertEqual(workflow.count('    - cron: "7 * * * *"'), 1)
        self.assertEqual(workflow.count('    - cron:'), 1)
        self.assertIn("  readonly-fleet:", workflow)
        self.assertIn("permissions:\n  contents: read", workflow)
        verifier = (ROOT / "scripts/verify-scheduled-fleet-candidate.py").read_text()
        self.assertIn('exact.get("event") == "schedule"', verifier)
        self.assertIn("if now - started >= timedelta(hours=3):", verifier)
        self.assertIn("verify_replay_source_blobs(", verifier)
        self.assertIn('current = matching[0]', verifier)
        self.assertNotIn("run_attempt: 2", workflow)
        self.assertNotIn("contents: write", workflow)
        self.assertNotIn("pull-requests: write", workflow)


if __name__=="__main__":
    main()
