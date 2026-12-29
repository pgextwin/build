#!/usr/bin/env python3
"""Unit tests for scripts/resolve_postgresql.py (network fully mocked)."""
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import resolve_postgresql as rp

SHA = "a" * 64


def versions_json(rows):
    return json.dumps(rows).encode()


BASE_ROWS = [
    {"major": "14", "latestMinor": "25", "current": False, "supported": False,
     "relDate": "2026-11-12", "eolDate": "2026-11-12", "firstRelDate": "2021-09-30"},
    {"major": "15", "latestMinor": "20", "current": False, "supported": True,
     "relDate": "2026-11-12", "eolDate": "2027-11-11", "firstRelDate": "2022-10-13"},
    {"major": "18", "latestMinor": "7", "current": False, "supported": True,
     "relDate": "2026-11-12", "eolDate": "2030-11-14", "firstRelDate": "2025-09-25"},
    {"major": "19", "latestMinor": "0", "current": True, "supported": True,
     "relDate": "2026-11-19", "eolDate": "2031-11-19", "firstRelDate": "2026-11-19"},
]


def rss(items):
    body = "".join(
        f"<item><title>{v}\n</title><description>{v} is the latest release"
        f"{' This version is unsupported!' if unsup else ''}</description></item>"
        for v, unsup in items)
    return f'<?xml version="1.0"?><rss version="2.0"><channel>{body}</channel></rss>'.encode()


BASE_RSS = rss([("19.0", False), ("18.7", False), ("15.20", False), ("14.25", True)])


class FakeFetcher:
    """existing: set of (major, minor, revision) whose sidecar exists."""

    def __init__(self, existing=(), json_body=None, rss_body=None,
                 json_status=200, rss_status=200, flaky=None, zip_bytes=b"zip-bytes"):
        self.existing = set(existing)
        self.json_body = versions_json(BASE_ROWS) if json_body is None else json_body
        self.rss_body = BASE_RSS if rss_body is None else rss_body
        self.json_status, self.rss_status = json_status, rss_status
        self.flaky = dict(flaky or {})  # url-substring -> remaining 503s
        self.zip_bytes = zip_bytes
        self.calls = []

    def _flaky(self, url):
        for key, count in list(self.flaky.items()):
            if key in url and count > 0:
                self.flaky[key] = count - 1
                return rp.Response(503)
        return None

    def _sidecar(self, url):
        name = url.rsplit("/", 1)[-1].removesuffix(".sha256")
        for major, minor, rev in self.existing:
            if rp.zip_name(major, minor, rev) == name:
                return name
        return None

    def head(self, url):
        self.calls.append(("HEAD", url))
        return self._flaky(url) or rp.Response(200 if self._sidecar(url) else 403)

    def get(self, url):
        self.calls.append(("GET", url))
        flaky = self._flaky(url)
        if flaky:
            return flaky
        if url == rp.VERSIONS_JSON_URL:
            return rp.Response(self.json_status, self.json_body)
        if url == rp.VERSIONS_RSS_URL:
            return rp.Response(self.rss_status, self.rss_body)
        name = self._sidecar(url)
        if name:
            return rp.Response(200, f"{SHA}  {name}\n".encode())
        return rp.Response(403)

    def download(self, url, dest):
        self.calls.append(("DOWNLOAD", url))
        Path(dest).write_bytes(self.zip_bytes)


NO_SLEEP = lambda *_: None


class ResolveTests(unittest.TestCase):
    def resolve(self, fetcher, major="18", **kw):
        return rp.resolve_major(fetcher, major, sleep=NO_SLEEP, **kw)

    def test_basic_resolution_probes_down_from_8(self):
        f = FakeFetcher(existing={("18", 7, 4)})
        r = self.resolve(f)
        self.assertEqual(r.version, "18.7-4")
        self.assertEqual(r.sha256, SHA)
        heads = [u for m, u in f.calls if m == "HEAD"]
        self.assertEqual(len(heads), 5)  # -8,-7,-6,-5 miss, -4 hit
        self.assertTrue(heads[0].endswith("-8-windows-x64-binaries.zip.sha256"))

    def test_trailing_zero_drop_corrected_by_rss(self):
        rows = [dict(r, latestMinor="2") if r["major"] == "15" else r for r in BASE_ROWS]
        f = FakeFetcher(existing={("15", 20, 4)}, json_body=versions_json(rows))
        r = self.resolve(f, "15")
        self.assertEqual(r.version, "15.20-4")
        self.assertTrue(any("trailing zero" in w for w in r.warnings))

    def test_rss_mismatch_other_than_trailing_zero_is_error(self):
        f = FakeFetcher(existing={("18", 7, 4)},
                        rss_body=rss([("19.0", False), ("18.9", False)]))
        with self.assertRaises(rp.ResolveError):
            self.resolve(f)

    def test_fallback_two_minors_back_with_warning(self):
        f = FakeFetcher(existing={("18", 5, 2)})
        r = self.resolve(f)
        self.assertEqual(r.version, "18.5-2")
        self.assertEqual(r.fallback_minors_back, 2)
        self.assertTrue(any("fell back" in w for w in r.warnings))

    def test_fallback_beyond_two_minors_fails(self):
        f = FakeFetcher(existing={("18", 4, 1)})
        with self.assertRaises(rp.ResolveError):
            self.resolve(f)

    def test_eol_rejected_by_default_allowed_with_flag(self):
        f = FakeFetcher(existing={("14", 25, 2)})
        with self.assertRaises(rp.ResolveError):
            self.resolve(f, "14")
        self.assertEqual(self.resolve(f, "14", allow_eol=True).version, "14.25-2")

    def test_503_retried_then_succeeds(self):
        f = FakeFetcher(existing={("18", 7, 4)}, flaky={"18.7-4": 2})
        self.assertEqual(self.resolve(f).version, "18.7-4")

    def test_503_exhaustion_is_explicit_error(self):
        f = FakeFetcher(existing={("18", 7, 4)}, flaky={"versions.json": 99})
        # json exhausts -> rss fallback still resolves
        r = self.resolve(f)
        self.assertEqual(r.source, "versions.rss")
        f2 = FakeFetcher(existing={("18", 7, 4)},
                         flaky={"versions.json": 99, "versions.rss": 99})
        with self.assertRaises(rp.ResolveError):
            self.resolve(f2)

    def test_versions_json_failure_falls_back_to_rss_once(self):
        f = FakeFetcher(existing={("18", 7, 4)}, json_status=403)
        r = self.resolve(f)
        self.assertEqual((r.version, r.source), ("18.7-4", "versions.rss"))

    def test_floor_minor_anomaly(self):
        f = FakeFetcher(existing={("18", 7, 4)})
        with self.assertRaises(rp.ResolveError):
            self.resolve(f, floor_minor=8)

    def test_sidecar_name_mismatch_rejected(self):
        with self.assertRaises(rp.ResolveError):
            rp.parse_sidecar(f"{SHA}  other.zip\n".encode(), "expected.zip")

    def test_override_version_requires_sidecar(self):
        f = FakeFetcher(existing={("18", 7, 4)})
        r = rp.resolve_override(f, "18.7-4", None, None, sleep=NO_SLEEP)
        self.assertEqual(r.sha256, SHA)
        with self.assertRaises(rp.ResolveError):
            rp.resolve_override(f, "20.0-1", None, None, sleep=NO_SLEEP)
        with self.assertRaises(rp.ResolveError):
            rp.resolve_override(f, "18.7", None, None, sleep=NO_SLEEP)

    def test_override_url_requires_sha_pair(self):
        f = FakeFetcher()
        with self.assertRaises(rp.ResolveError):
            rp.resolve_override(f, None, "https://example.invalid/pg.zip", None)
        r = rp.resolve_override(f, None, "https://example.invalid/pg.zip", SHA)
        self.assertEqual(r.zip_name, "pg.zip")

    def test_download_verifies_sha_and_deletes_on_mismatch(self):
        payload = b"real-zip"
        good_sha = hashlib.sha256(payload).hexdigest()
        f = FakeFetcher(zip_bytes=payload)
        r = rp.Resolved("18", 7, 4, "18.7-4", "pg.zip", "https://x/pg.zip",
                        good_sha, "override")
        with tempfile.TemporaryDirectory() as td:
            path = rp.download_and_verify(f, r, Path(td))
            self.assertEqual(path.read_bytes(), payload)
            r.sha256 = SHA
            with self.assertRaises(rp.ResolveError):
                rp.download_and_verify(f, r, Path(td))
            self.assertFalse((Path(td) / "pg.zip").exists())

    def test_diff_report_read_only_statuses(self):
        f = FakeFetcher(existing={("15", 20, 4), ("18", 7, 4), ("19", 0, 4)})
        metadata = {"postgresql": [
            {"major": 15, "chocolateyVersion": "15.20.1"},
            {"major": 18, "chocolateyVersion": "18.7.4"},
            {"major": 19, "chocolateyVersion": "19.0.1"},
        ]}
        report = rp.diff_report(f, metadata, sleep=NO_SLEEP)
        self.assertTrue(report["readOnly"])
        self.assertEqual(report["currentMajor"], "19")
        self.assertTrue(report["currentMajorPinned"])
        statuses = {r["major"]: r["status"] for r in report["rows"]}
        self.assertEqual(statuses["15"], "new-edb-revision-available")
        self.assertEqual(statuses["18"], "up-to-date")
        self.assertEqual(statuses["19"], "new-edb-revision-available")
        self.assertEqual(report["rows"][0]["nextPinSha256"], SHA)
        self.assertFalse(any(m == "DOWNLOAD" for m, _ in f.calls))

    def test_diff_new_minor_and_current_not_pinned(self):
        f = FakeFetcher(existing={("18", 7, 4)})
        metadata = {"postgresql": [{"major": 18, "chocolateyVersion": "18.6.5"}]}
        report = rp.diff_report(f, metadata, sleep=NO_SLEEP)
        self.assertEqual(report["rows"][0]["status"], "new-minor-available")
        self.assertFalse(report["currentMajorPinned"])

    def test_production_pin_edb_revision(self):
        f = FakeFetcher(existing={("18", 7, 4)})
        row = rp.diff_report(f, {"postgresql": [{"major": 18, "edbZipVersion": "18.7-4"}]}, sleep=NO_SLEEP)["rows"][0]
        self.assertEqual(row["status"], "up-to-date")
        self.assertEqual(row["pinnedRevision"], 4)

    def test_main_current_and_supported(self):
        f = FakeFetcher(existing={("15", 20, 4), ("18", 7, 4), ("19", 0, 4)})
        self.assertEqual(rp.main(["resolve", "--current"], fetcher=f), 0)
        self.assertEqual(rp.main(["resolve", "--supported"], fetcher=f), 0)
        self.assertEqual(rp.main(["resolve", "--major", "14"], fetcher=f), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
