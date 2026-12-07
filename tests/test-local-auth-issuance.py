#!/usr/bin/env python3
"""Offline unit tests for local-auth-issuance dispatch polling retry and sanitized errors."""
from contextlib import redirect_stderr
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))


def load_module(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


issuance = load_module("local-auth-issuance")
RUN_ENDPOINT = f"{issuance.PREFIX}/actions/runs/47653358547"


class LocalAuthIssuanceTests(unittest.TestCase):
    def test_first_404_then_completed_retries_once_with_1s_backoff(self):
        sleeps = []
        responses = iter([
            issuance.GitHubRequestError(RUN_ENDPOINT, 404),
            {"status": "completed", "conclusion": "success"},
        ])

        def fake_fetch(endpoint):
            self.assertEqual(endpoint, RUN_ENDPOINT)
            item = next(responses)
            if isinstance(item, Exception):
                raise item
            return item

        run = issuance.poll_run_until_completed(RUN_ENDPOINT, fetch=fake_fetch, sleep=sleeps.append)
        self.assertEqual(run, {"status": "completed", "conclusion": "success"})
        self.assertEqual(sleeps, [1])

    def test_503_then_completed_retries_with_backoff(self):
        sleeps = []
        responses = iter([
            issuance.GitHubRequestError(RUN_ENDPOINT, 503),
            issuance.GitHubRequestError(RUN_ENDPOINT, 502),
            {"status": "completed", "conclusion": "success"},
        ])

        def fake_fetch(endpoint):
            item = next(responses)
            if isinstance(item, Exception):
                raise item
            return item

        run = issuance.poll_run_until_completed(RUN_ENDPOINT, fetch=fake_fetch, sleep=sleeps.append)
        self.assertEqual(run["conclusion"], "success")
        self.assertEqual(sleeps, [1, 2])

    def test_six_transient_failures_stop_after_five_sleeps(self):
        sleeps = []
        attempts = 0

        def fake_fetch(endpoint):
            nonlocal attempts
            attempts += 1
            raise issuance.GitHubRequestError(endpoint, 404)

        with self.assertRaises(issuance.GitHubRequestError) as caught:
            issuance.poll_run_until_completed(RUN_ENDPOINT, fetch=fake_fetch, sleep=sleeps.append)
        self.assertEqual(attempts, 6)
        self.assertEqual(sleeps, [1, 2, 4, 8, 8])
        self.assertEqual(sum(sleeps), 23)
        self.assertEqual(caught.exception.status, 404)
        self.assertEqual(caught.exception.endpoint, RUN_ENDPOINT)
        self.assertEqual(str(caught.exception), f"GitHub GET {RUN_ENDPOINT} failed: HTTP 404")

    def test_permanent_4xx_does_not_retry(self):
        for status in (401, 403, 422):
            with self.subTest(status=status):
                sleeps = []
                attempts = 0

                def fake_fetch(endpoint, code=status):
                    nonlocal attempts
                    attempts += 1
                    raise issuance.GitHubRequestError(endpoint, code)

                with self.assertRaises(issuance.GitHubRequestError) as caught:
                    issuance.poll_run_until_completed(
                        RUN_ENDPOINT, fetch=fake_fetch, sleep=sleeps.append)
                self.assertEqual(attempts, 1)
                self.assertEqual(sleeps, [])
                self.assertEqual(caught.exception.status, status)

    def test_unknown_status_and_malformed_json_do_not_retry(self):
        # Unknown HTTP status (e.g., transport/timeout error)
        sleeps = []
        attempts = 0

        def transport_fail(endpoint):
            nonlocal attempts
            attempts += 1
            raise issuance.GitHubRequestError(endpoint, None)

        with self.assertRaises(issuance.GitHubRequestError) as caught:
            issuance.poll_run_until_completed(RUN_ENDPOINT, fetch=transport_fail, sleep=sleeps.append)
        self.assertEqual(attempts, 1)
        self.assertEqual(sleeps, [])
        self.assertEqual(str(caught.exception), f"GitHub GET {RUN_ENDPOINT} failed: HTTP unknown")

        # Malformed JSON from fetch
        sleeps = []
        attempts = 0

        def bad_json(endpoint):
            nonlocal attempts
            attempts += 1
            return json.loads("{not-json")

        with self.assertRaises(json.JSONDecodeError):
            issuance.poll_run_until_completed(RUN_ENDPOINT, fetch=bad_json, sleep=sleeps.append)
        self.assertEqual(attempts, 1)
        self.assertEqual(sleeps, [])

    def test_in_progress_poll_timing_and_retry_budget_separation(self):
        sleeps = []
        responses = [
            issuance.GitHubRequestError(RUN_ENDPOINT, 404),
            {"status": "queued"},
            {"status": "in_progress"},
            issuance.GitHubRequestError(RUN_ENDPOINT, 500),
            {"status": "completed", "conclusion": "success"},
        ]
        idx = 0

        def fake_fetch(endpoint):
            nonlocal idx
            item = responses[idx]
            idx += 1
            if isinstance(item, Exception):
                raise item
            return item

        run = issuance.poll_run_until_completed(RUN_ENDPOINT, fetch=fake_fetch, sleep=sleeps.append)
        self.assertEqual(run, {"status": "completed", "conclusion": "success"})
        # Backoff sleeps (1, 2) separated from normal 5s status poll sleeps (5, 5)
        self.assertEqual(sleeps, [1, 5, 5, 2])

    def test_request_parses_http_status_without_leaking_secrets_or_raw_stderr(self):
        secret_token = "ghs_SUPER_SECRET_DO_NOT_LEAK_12345"
        raw_stderr = (
            f"gh: Not Found (HTTP 404)\nAuthorization: Bearer {secret_token}\n"
            '{"message":"Not Found","secret":"hidden"}\n'
        ).encode("utf-8")
        proc = subprocess.CompletedProcess(["gh"], 1, b"", raw_stderr)
        with patch.dict(os.environ, {"LOCAL_AUTH_ISSUER_TOKEN": secret_token}), \
                patch.object(issuance.subprocess, "run", return_value=proc):
            with self.assertRaises(issuance.GitHubRequestError) as caught:
                issuance.request(RUN_ENDPOINT)
        msg = str(caught.exception)
        self.assertEqual(msg, f"GitHub GET {RUN_ENDPOINT} failed: HTTP 404")
        self.assertNotIn(secret_token, msg)
        self.assertNotIn("Authorization", msg)
        self.assertNotIn("hidden", msg)

    def test_request_timeout_maps_to_unknown_status(self):
        with patch.dict(os.environ, {"LOCAL_AUTH_ISSUER_TOKEN": "tok"}), \
                patch.object(issuance.subprocess, "run",
                             side_effect=subprocess.TimeoutExpired(["gh"], 30)):
            with self.assertRaises(issuance.GitHubRequestError) as caught:
                issuance.request(RUN_ENDPOINT)
        self.assertIsNone(caught.exception.status)
        self.assertEqual(str(caught.exception), f"GitHub GET {RUN_ENDPOINT} failed: HTTP unknown")

    def test_receive_never_retries_dispatch_post_and_logs_sanitized_stderr_once(self):
        calls = []

        def fake_request(endpoint, *, payload=None):
            calls.append((endpoint, payload is not None))
            if endpoint.endswith(f"/actions/workflows/{issuance.WORKFLOW_ID}"):
                return json.dumps({"path": issuance.WORKFLOW_PATH, "state": "active"}).encode()
            if endpoint.endswith("/git/ref/heads/main"):
                return json.dumps({"object": {"sha": "a" * 40}}).encode()
            if endpoint.endswith("/dispatches"):
                raise issuance.GitHubRequestError(endpoint, 503, method="POST")
            raise AssertionError(f"unexpected endpoint: {endpoint}")

        class DummyVerifier:
            @staticmethod
            def _hex(value, length, code):
                assert len(value) == length

            @staticmethod
            def _positive_integer(value, code):
                assert value > 0

        stderr = io.StringIO()
        with patch.dict(os.environ, {"LOCAL_AUTH_ISSUER_TOKEN": "tok"}), \
                patch.object(issuance, "request", side_effect=fake_request), \
                redirect_stderr(stderr):
            with self.assertRaises(ValueError) as caught:
                issuance.receive(
                    "pgextwin/build", "b" * 40, 47653197106, DummyVerifier, extension="hypopg")
        dispatch_calls = [c for c in calls if c[0].endswith("/dispatches")]
        self.assertEqual(len(dispatch_calls), 1)
        expected = f"GitHub POST {issuance.PREFIX}/actions/workflows/{issuance.WORKFLOW_ID}/dispatches failed: HTTP 503"
        self.assertEqual(str(caught.exception), expected)
        self.assertEqual(stderr.getvalue().strip(), expected)


if __name__ == "__main__":
    unittest.main()
