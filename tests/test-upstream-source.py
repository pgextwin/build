#!/usr/bin/env python3
"""Unit tests for multi-host upstream_source.py and strategy/host SSOT."""
from __future__ import annotations

import base64
import importlib
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import upstream_source
import update_watch_lib


class UpstreamSourceHostAndTokenTests(unittest.TestCase):
    def test_host_defaults_and_rejects_unknown(self):
        self.assertEqual(upstream_source.normalize_host(None), "github.com")
        self.assertEqual(upstream_source.normalize_host("github.com"), "github.com")
        self.assertEqual(upstream_source.normalize_host("gitlab.com"), "gitlab.com")
        self.assertEqual(upstream_source.upstream_host({"repository": "a/b"}), "github.com")
        self.assertEqual(
            upstream_source.upstream_host({"host": "gitlab.com", "repository": "dalibo/postgresql_anonymizer"}),
            "gitlab.com",
        )
        with self.assertRaises(upstream_source.UpstreamSourceError):
            upstream_source.normalize_host("bitbucket.org")

    def test_github_token_strictly_limited_to_api_github_com(self):
        gh_headers = upstream_source.build_request_headers(
            "https://api.github.com/repos/a/b/releases?per_page=100",
            token="ghp_secret_token",
        )
        self.assertEqual(gh_headers["Authorization"], "Bearer ghp_secret_token")
        self.assertEqual(gh_headers["Accept"], "application/vnd.github+json")
        self.assertEqual(gh_headers["X-GitHub-Api-Version"], "2022-11-28")

        for non_api_url in (
            "https://gitlab.com/api/v4/projects/dalibo%2Fpostgresql_anonymizer/repository/tags?per_page=100",
            "https://codeload.github.com/a/b/tar.gz/" + "a" * 40,
            "https://github.com/a/b",
            "https://api.github.com.evil.example/repos/a/b/tags",
        ):
            with self.subTest(url=non_api_url):
                headers = upstream_source.build_request_headers(non_api_url, token="ghp_secret_token")
                self.assertNotIn("Authorization", headers)
                self.assertNotIn("X-GitHub-Api-Version", headers)

    def test_rejects_non_https_urls(self):
        with self.assertRaises(upstream_source.UpstreamSourceError):
            upstream_source.build_request_headers("http://api.github.com/repos/a/b/tags", token="t")

    def test_urls_for_github_and_gitlab(self):
        sha = "af44448668924dbe4c9b952ef7cc4ccf8b7091b3"
        self.assertEqual(
            upstream_source.archive_url("github.com", "a/b", sha),
            f"https://codeload.github.com/a/b/tar.gz/{sha}",
        )
        self.assertEqual(
            upstream_source.archive_url("gitlab.com", "dalibo/postgresql_anonymizer", sha),
            f"https://gitlab.com/dalibo/postgresql_anonymizer/-/archive/{sha}/postgresql_anonymizer-{sha}.tar.gz",
        )
        self.assertEqual(
            upstream_source.list_url("gitlab.com", "dalibo/postgresql_anonymizer", "tags"),
            "https://gitlab.com/api/v4/projects/dalibo%2Fpostgresql_anonymizer/repository/tags?per_page=100",
        )
        self.assertEqual(
            upstream_source.list_url("gitlab.com", "dalibo/postgresql_anonymizer", "releases"),
            "https://gitlab.com/api/v4/projects/dalibo%2Fpostgresql_anonymizer/releases?per_page=100",
        )
        self.assertEqual(
            upstream_source.tag_web_url("gitlab.com", "dalibo/postgresql_anonymizer", "3.4.0"),
            "https://gitlab.com/dalibo/postgresql_anonymizer/-/tree/3.4.0",
        )
        self.assertEqual(
            upstream_source.clone_url("gitlab.com", "dalibo/postgresql_anonymizer"),
            "https://gitlab.com/dalibo/postgresql_anonymizer.git",
        )

    def test_gitlab_watch_and_peel_and_file_and_tree(self):
        sha = "af44448668924dbe4c9b952ef7cc4ccf8b7091b3"
        ext = {
            "name": "anon",
            "upstream": {
                "host": "gitlab.com",
                "repository": "dalibo/postgresql_anonymizer",
                "ref": "3.4.0",
                "version": "3.4.0",
                "commit": sha,
            },
            "postgresql": {"majors": [15, 16, 17, 18, 19]},
            "watch": {
                "strategy": "tags",
                "prereleases": False,
                "stableTagPattern": r"^(?P<version>[0-9]+\.[0-9]+\.[0-9]+)$",
            },
        }
        watch = update_watch_lib.resolve_watch(ext)
        seen_urls = []

        def fake_fetch(url):
            seen_urls.append(url)
            if url.endswith("/repository/tags?per_page=100"):
                return [{"name": "3.5.0"}, {"name": "3.6.0-rc1"}, {"name": "3.4.0"}]
            if "/repository/tags/3.5.0" in url:
                return {"name": "3.5.0", "commit": {"id": "b" * 40}}
            if "/repository/files/" in url:
                return {
                    "encoding": "base64",
                    "content": base64.b64encode(b"default_version = '3.5.0'\n").decode("ascii"),
                }
            if "/repository/tree" in url:
                return [{"path": "data/identifier.csv", "type": "blob", "id": "c" * 40}]
            raise AssertionError(f"Unexpected URL: {url}")

        res = update_watch_lib.detect_extension_update(
            ext, watch, fake_fetch, "2026-12-13T00:00:00Z", "pgextwin/build", "0" * 40
        )
        self.assertEqual(res["status"], "update-available")
        self.assertEqual(res["candidate"]["ref"], "3.5.0")
        self.assertEqual(res["candidate"]["url"], "https://gitlab.com/dalibo/postgresql_anonymizer/-/tree/3.5.0")
        self.assertEqual(
            upstream_source.peel_tag("gitlab.com", "dalibo/postgresql_anonymizer", "3.5.0", fake_fetch),
            "b" * 40,
        )
        self.assertIn(
            "default_version = '3.5.0'",
            upstream_source.fetch_file_text("gitlab.com", "dalibo/postgresql_anonymizer", "anon.control", sha, fake_fetch),
        )
        tree = upstream_source.fetch_tree("gitlab.com", "dalibo/postgresql_anonymizer", sha, fake_fetch)
        self.assertEqual(tree[0]["path"], "data/identifier.csv")

    def test_watch_source_and_github_prefix_rejected(self):
        ext = {
            "name": "sample",
            "upstream": {"repository": "a/b", "ref": "v1.0.0", "version": "1.0.0"},
        }
        with self.assertRaises(update_watch_lib.WatchError):
            update_watch_lib.validate_watch_semantics(
                ext,
                {"repository": "a/b", "source": "github", "strategy": "releases", "prereleases": False, "stableTagPattern": "^v1$"},
            )
        with self.assertRaises(update_watch_lib.WatchError):
            update_watch_lib.validate_watch_semantics(
                ext,
                {"repository": "a/b", "strategy": "github-releases", "prereleases": False, "stableTagPattern": "^v1$"},
            )

    def test_signing_auth_uses_gitlab_archive_url(self):
        auth = importlib.import_module("central-signing-auth")
        sha = "af44448668924dbe4c9b952ef7cc4ccf8b7091b3"
        seen = []

        class DummyResp:
            def __enter__(self):
                import io
                return io.BytesIO(b"tarball-bytes")
            def __exit__(self, *a):
                return False

        def fake_urlopen(req, timeout=60):
            seen.append(req.full_url)
            return DummyResp()

        with patch.object(upstream_source, "urlopen", side_effect=fake_urlopen):
            digest = auth.upstream_digest("dalibo/postgresql_anonymizer", sha, host="gitlab.com")
        self.assertEqual(len(digest), 64)
        self.assertEqual(
            seen,
            [f"https://gitlab.com/dalibo/postgresql_anonymizer/-/archive/{sha}/postgresql_anonymizer-{sha}.tar.gz"],
        )


    def test_local_auth_candidate_versioned_sources_gitlab_license(self):
        from datetime import datetime, timezone
        import hashlib
        lac = importlib.import_module("local-auth-candidate")
        sha = "af44448668924dbe4c9b952ef7cc4ccf8b7091b3"
        target_sha = "429b4038115d30f2d750d7b942535694b5b803c5"
        lic_bytes = b"PostgreSQL License\n"
        encoded = base64.b64encode(lic_bytes).decode("ascii")
        seen = []

        def fake_fetch(url):
            seen.append(url)
            if url == f"https://gitlab.com/api/v4/projects/dalibo%2Fpostgresql_anonymizer/repository/files/LICENSE.md?ref={sha}":
                return {"encoding": "base64", "content": encoded}
            if url == f"https://api.github.com/repos/pgextwin/build/contents/extensions/anon/licenses/LICENSE?ref={target_sha}":
                return {"type": "file", "name": "LICENSE", "path": "extensions/anon/licenses/LICENSE", "sha": hashlib.sha1(f"blob {len(lic_bytes)}\0".encode("ascii") + lic_bytes).hexdigest(), "size": len(lic_bytes), "encoding": "base64", "content": encoded}
            raise AssertionError(f"unexpected url: {url}")

        extension = {
            "name": "anon",
            "upstream": {
                "host": "gitlab.com",
                "repository": "dalibo/postgresql_anonymizer",
                "ref": "3.4.0",
                "version": "3.4.0",
                "commit": sha,
            },
        }
        matrix = [{
            "major": 19,
            "upstreamRef": "3.4.0",
            "upstreamVersion": "3.4.0",
            "upstreamCommit": sha,
            "licenseFiles": [{"repositoryPath": "licenses/LICENSE", "upstreamPath": "LICENSE.md"}],
        }]
        with patch.object(lac, "build_matrix", return_value=("true", matrix)):
            sources = lac.versioned_sources(
                extension, "pgextwin/build", target_sha, fake_fetch,
                datetime(2026, 12, 13, 12, 0, tzinfo=timezone.utc), extension_name="anon",
            )
        self.assertEqual(len(sources), 1)
        self.assertEqual(sources[0]["licenses"][0]["sha256"], hashlib.sha256(lic_bytes).hexdigest())
        self.assertEqual(
            seen,
            [
                f"https://gitlab.com/api/v4/projects/dalibo%2Fpostgresql_anonymizer/repository/files/LICENSE.md?ref={sha}",
                f"https://api.github.com/repos/pgextwin/build/contents/extensions/anon/licenses/LICENSE?ref={target_sha}",
            ],
        )

if __name__ == "__main__":
    unittest.main()
