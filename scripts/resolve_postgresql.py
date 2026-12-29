#!/usr/bin/env python3
"""Resolve/download the latest PostgreSQL minor for Windows x64 from EDB.

Owner-approved design 2026-12-29 (1A/2A/3A/4A):
- Auto-resolution (postgresql.org versions.json + EDB ZIP) is for staging
  candidate/probe CI, local tests, and catalog cli-install-e2e only.
  Formal production (pgextwin/build) stays fixed-pin; unifying it to an
  EDB ZIP + pre-pinned SHA256 is deferred (2A) and not done here.
- Read-only diff mode reports new minors/revisions/current changes and the
  next-pin SHA256. It never updates anything (3A).
- Minimal robust set (4A): versions.json + versions.rss cross-check
  (trailing-zero drop defence, e.g. 15.20 reported as latestMinor "2"),
  EDB revision HEAD probe -8..1, fallback at most 2 minors back with a
  warning, mandatory .sha256 sidecar verification for auto-resolved
  downloads, supported:false rejected by default, resolved version and
  SHA256 always logged. Beta/RC are out of scope; use an explicit
  override (full version, or URL + SHA256).
- `current` is only for update detection and the local default; it never
  drives a CI matrix or supportedPgMajors.

Stdlib only. Network access goes through a small fetcher object so unit
tests can mock it; live checks use HEAD / ~100-byte sidecar GETs only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

VERSIONS_JSON_URL = "https://www.postgresql.org/versions.json"
VERSIONS_RSS_URL = "https://www.postgresql.org/versions.rss"
EDB_BASE = "https://get.enterprisedb.com/postgresql"
MAX_REVISION = 8
MAX_MINOR_FALLBACK = 2
MAX_ATTEMPTS = 3
USER_AGENT = "pgextwin-resolve-postgresql/1"


class ResolveError(Exception):
    pass


@dataclass
class Response:
    status: int
    body: bytes = b""
    headers: dict = field(default_factory=dict)


class UrllibFetcher:
    """Real fetcher. HEAD/GET only; never downloads a ZIP implicitly."""

    def _request(self, method: str, url: str) -> Response:
        req = urllib.request.Request(url, method=method, headers={"User-Agent": USER_AGENT})
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                body = resp.read() if method == "GET" else b""
                return Response(resp.status, body, dict(resp.headers.items()))
        except urllib.error.HTTPError as e:
            return Response(e.code, b"", dict(e.headers.items()) if e.headers else {})
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise ResolveError(f"network error for {url}: {e}") from e

    def head(self, url: str) -> Response:
        return self._request("HEAD", url)

    def get(self, url: str) -> Response:
        return self._request("GET", url)

    def download(self, url: str, dest: Path) -> None:
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        try:
            with urllib.request.urlopen(req, timeout=300) as resp, open(dest, "wb") as fh:
                while True:
                    chunk = resp.read(1024 * 1024)
                    if not chunk:
                        break
                    fh.write(chunk)
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise ResolveError(f"download failed for {url}: {e}") from e


def _with_retry(fn, url: str, sleep=time.sleep):
    """429/5xx: finite retry (max 3 attempts). 403/404 pass through as
    'nonexistent'. Network errors (ResolveError) are retried too."""
    last = None
    for attempt in range(1, MAX_ATTEMPTS + 1):
        try:
            resp = fn(url)
        except ResolveError as e:
            last = e
            if attempt < MAX_ATTEMPTS:
                sleep(2 ** (attempt - 1))
                continue
            raise
        if resp.status == 429 or resp.status >= 500:
            last = ResolveError(f"HTTP {resp.status} for {url}")
            if attempt < MAX_ATTEMPTS:
                sleep(2 ** (attempt - 1))
                continue
            raise last
        return resp
    raise last  # pragma: no cover


@dataclass
class MajorInfo:
    major: str
    latest_minor: int
    current: bool
    supported: bool
    rel_date: str = ""
    eol_date: str = ""


def parse_versions_json(body: bytes) -> dict[str, MajorInfo]:
    try:
        rows = json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as e:
        raise ResolveError(f"versions.json is not valid JSON: {e}") from e
    if not isinstance(rows, list) or not rows:
        raise ResolveError("versions.json schema error: expected non-empty array")
    out: dict[str, MajorInfo] = {}
    currents = 0
    for row in rows:
        try:
            major = str(row["major"])
            minor = int(str(row["latestMinor"]))
            current = bool(row["current"])
            supported = bool(row["supported"])
        except (KeyError, TypeError, ValueError) as e:
            raise ResolveError(f"versions.json schema error in row {row!r}: {e}") from e
        if major in out:
            raise ResolveError(f"versions.json schema error: duplicate major {major}")
        currents += 1 if current else 0
        out[major] = MajorInfo(major, minor, current, supported,
                               str(row.get("relDate", "")), str(row.get("eolDate", "")))
    if currents > 1:
        raise ResolveError("versions.json schema error: more than one current major")
    return out


def parse_versions_rss(body: bytes) -> dict[str, MajorInfo]:
    """RSS titles are full 'MAJOR.MINOR' strings (no trailing-zero drop)."""
    try:
        root = ET.fromstring(body)
    except ET.ParseError as e:
        raise ResolveError(f"versions.rss is not valid XML: {e}") from e
    out: dict[str, MajorInfo] = {}
    for item in root.iter("item"):
        title = (item.findtext("title") or "").strip()
        desc = item.findtext("description") or ""
        m = re.fullmatch(r"(\d+)\.(\d+)", title)
        if not m:
            continue
        major, minor = m.group(1), int(m.group(2))
        supported = "unsupported" not in desc.lower()
        out[major] = MajorInfo(major, minor, False, supported)
    if not out:
        raise ResolveError("versions.rss contained no version items")
    # RSS has no current flag; infer current as the highest supported major.
    supported_majors = [int(m) for m, i in out.items() if i.supported]
    if supported_majors:
        out[str(max(supported_majors))].current = True
    return out


def cross_check_minor(major: str, json_minor: int, rss: dict[str, MajorInfo],
                      warnings: list[str]) -> int:
    """Defend against the versions.json trailing-zero drop (15.20 -> "2")."""
    info = rss.get(major)
    if info is None:
        return json_minor
    rss_minor = info.latest_minor
    if rss_minor == json_minor:
        return json_minor
    if rss_minor == json_minor * 10 or json_minor == rss_minor * 10:
        fixed = max(rss_minor, json_minor)
        warnings.append(
            f"versions.json latestMinor {json_minor} for PG{major} disagrees with "
            f"versions.rss {rss_minor} by a trailing zero; using {fixed}")
        return fixed
    raise ResolveError(
        f"versions.json latestMinor {json_minor} for PG{major} disagrees with "
        f"versions.rss {rss_minor}; refusing to guess")


def fetch_major_table(fetcher, warnings: list[str], sleep=time.sleep):
    """versions.json primary; one fallback to versions.rss; both fail = error.
    Returns (table, rss_table_or_None, source)."""
    rss_table = None
    try:
        resp = _with_retry(fetcher.get, VERSIONS_JSON_URL, sleep)
        if resp.status != 200:
            raise ResolveError(f"versions.json HTTP {resp.status}")
        table = parse_versions_json(resp.body)
    except ResolveError as json_err:
        try:
            resp = _with_retry(fetcher.get, VERSIONS_RSS_URL, sleep)
            if resp.status != 200:
                raise ResolveError(f"versions.rss HTTP {resp.status}")
            rss_table = parse_versions_rss(resp.body)
        except ResolveError as rss_err:
            raise ResolveError(
                f"versions.json failed ({json_err}) and versions.rss fallback "
                f"failed ({rss_err}); explicit failure, no silent pin fallback")
        warnings.append(f"versions.json unavailable ({json_err}); used versions.rss")
        return rss_table, rss_table, "versions.rss"
    # Cross-check source; RSS failure alone is not fatal but is logged.
    try:
        resp = _with_retry(fetcher.get, VERSIONS_RSS_URL, sleep)
        if resp.status == 200:
            rss_table = parse_versions_rss(resp.body)
        else:
            warnings.append(f"versions.rss cross-check unavailable: HTTP {resp.status}")
    except ResolveError as e:
        warnings.append(f"versions.rss cross-check unavailable: {e}")
    return table, rss_table, "versions.json"


def zip_name(major: str, minor: int, revision: int) -> str:
    return f"postgresql-{major}.{minor}-{revision}-windows-x64-binaries.zip"


def probe_revision(fetcher, major: str, minor: int, sleep=time.sleep):
    """HEAD probe revisions -8..1 on the .sha256 sidecar; on the first hit,
    GET the ~100-byte sidecar to obtain the expected SHA256.
    Returns (revision, sha256) or None if every revision is 403/404."""
    for revision in range(MAX_REVISION, 0, -1):
        name = zip_name(major, minor, revision)
        sidecar_url = f"{EDB_BASE}/{name}.sha256"
        resp = _with_retry(fetcher.head, sidecar_url, sleep)
        if resp.status in (403, 404):
            continue
        if resp.status != 200:
            raise ResolveError(f"HEAD {sidecar_url} -> HTTP {resp.status}")
        got = _with_retry(fetcher.get, sidecar_url, sleep)
        if got.status != 200:
            raise ResolveError(f"GET {sidecar_url} -> HTTP {got.status}")
        sha = parse_sidecar(got.body, name)
        if revision == MAX_REVISION:
            print(f"WARNING: PG{major}.{minor} resolved at revision -{MAX_REVISION}, "
                  f"the probe ceiling; a newer EDB revision may exist", file=sys.stderr)
        return revision, sha
    return None


def parse_sidecar(body: bytes, expected_name: str) -> str:
    text = body.decode("utf-8", "replace").strip()
    m = re.fullmatch(r"([0-9a-fA-F]{64})\s+\*?(\S+)", text)
    if not m:
        raise ResolveError(f"malformed .sha256 sidecar for {expected_name}: {text[:120]!r}")
    if m.group(2) != expected_name:
        raise ResolveError(
            f".sha256 sidecar names {m.group(2)!r}, expected {expected_name!r}")
    return m.group(1).lower()


@dataclass
class Resolved:
    major: str
    minor: int
    revision: int
    version: str            # e.g. 18.7-4
    zip_name: str
    url: str
    sha256: str
    source: str             # versions.json / versions.rss / override
    current: bool = False
    supported: bool = True
    fallback_minors_back: int = 0
    warnings: list = field(default_factory=list)
    resolved_at_utc: str = ""

    def receipt(self) -> dict:
        return {"schema": "pgextwin.postgresql-resolution/v1", **asdict(self)}


def resolve_major(fetcher, major: str, *, allow_eol: bool = False,
                  floor_minor: int | None = None, sleep=time.sleep,
                  table=None, rss_table=None, source=None) -> Resolved:
    warnings: list[str] = []
    if table is None:
        table, rss_table, source = fetch_major_table(fetcher, warnings, sleep)
    info = table.get(str(major))
    if info is None:
        raise ResolveError(f"major {major} not present in {source}")
    if not info.supported and not allow_eol:
        raise ResolveError(
            f"PG{major} is supported:false (EOL {info.eol_date or 'unknown'}); "
            f"pass --allow-eol only for past verification")
    minor = info.latest_minor
    if rss_table is not None and source == "versions.json":
        minor = cross_check_minor(str(major), minor, rss_table, warnings)
    if floor_minor is not None and minor < floor_minor:
        raise ResolveError(
            f"resolved minor {minor} for PG{major} is below floor {floor_minor}; "
            f"treating as feed anomaly")
    for back in range(0, MAX_MINOR_FALLBACK + 1):
        candidate = minor - back
        if candidate < 0:
            break
        hit = probe_revision(fetcher, str(major), candidate, sleep)
        if hit is None:
            continue
        revision, sha = hit
        if back:
            warnings.append(
                f"EDB has not published PG{major}.{minor} yet; fell back "
                f"{back} minor(s) to {major}.{candidate}-{revision}")
        name = zip_name(str(major), candidate, revision)
        resolved = Resolved(
            major=str(major), minor=candidate, revision=revision,
            version=f"{major}.{candidate}-{revision}", zip_name=name,
            url=f"{EDB_BASE}/{name}", sha256=sha, source=source,
            current=info.current, supported=info.supported,
            fallback_minors_back=back, warnings=warnings,
            resolved_at_utc=datetime.now(timezone.utc).isoformat())
        print(f"resolved PostgreSQL {resolved.version} sha256={sha} "
              f"source={source}", file=sys.stderr)
        for w in warnings:
            print(f"WARNING: {w}", file=sys.stderr)
        return resolved
    raise ResolveError(
        f"no EDB Windows ZIP found for PG{major}.{minor} or "
        f"{MAX_MINOR_FALLBACK} minors back (all revisions 403/404)")


def resolve_override(fetcher, override_version: str | None,
                     override_url: str | None, override_sha256: str | None,
                     sleep=time.sleep) -> Resolved:
    """Beta/RC / pinned path. Exactly one form must be given."""
    if override_version:
        m = re.fullmatch(r"(\d+)\.(\d+)-(\d+)", override_version)
        if not m:
            raise ResolveError(
                f"--override-version must look like 18.7-4, got {override_version!r}")
        major, minor, revision = m.group(1), int(m.group(2)), int(m.group(3))
        name = zip_name(major, minor, revision)
        sidecar_url = f"{EDB_BASE}/{name}.sha256"
        got = _with_retry(fetcher.get, sidecar_url, sleep)
        if got.status != 200:
            raise ResolveError(
                f"override {override_version}: .sha256 sidecar HTTP {got.status}; "
                f"sidecar verification is mandatory, use --override-url + "
                f"--override-sha256 for builds without a sidecar")
        sha = parse_sidecar(got.body, name)
        if override_sha256 and override_sha256.lower() != sha:
            raise ResolveError("override SHA256 does not match .sha256 sidecar")
        return Resolved(major, minor, revision, override_version, name,
                        f"{EDB_BASE}/{name}", sha, "override",
                        resolved_at_utc=datetime.now(timezone.utc).isoformat())
    if override_url or override_sha256:
        if not (override_url and override_sha256):
            raise ResolveError("--override-url and --override-sha256 must be given together")
        if not re.fullmatch(r"[0-9a-fA-F]{64}", override_sha256):
            raise ResolveError("--override-sha256 must be 64 hex characters")
        name = override_url.rstrip("/").rsplit("/", 1)[-1]
        return Resolved("", -1, -1, name, name, override_url,
                        override_sha256.lower(), "override",
                        resolved_at_utc=datetime.now(timezone.utc).isoformat())
    raise ResolveError("no override given")


def download_and_verify(fetcher, resolved: Resolved, dest_dir: Path) -> Path:
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / resolved.zip_name
    fetcher.download(resolved.url, dest)
    digest = hashlib.sha256()
    with open(dest, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    actual = digest.hexdigest()
    if actual != resolved.sha256:
        dest.unlink(missing_ok=True)
        raise ResolveError(
            f"SHA256 mismatch for {resolved.zip_name}: expected "
            f"{resolved.sha256}, got {actual}; file deleted")
    print(f"verified {resolved.zip_name} sha256={actual}", file=sys.stderr)
    return dest


def diff_report(fetcher, metadata: dict, sleep=time.sleep) -> dict:
    """Read-only (3A): compare pinned metadata against latest resolution.
    Pins are chocolateyVersion 'MAJOR.MINOR.REV' or minor 'MAJOR.MINOR'."""
    warnings: list[str] = []
    table, rss_table, source = fetch_major_table(fetcher, warnings, sleep)
    rows = []
    pinned_majors = []
    for entry in metadata.get("postgresql", []):
        major = str(entry["major"])
        pinned_majors.append(major)
        pin = str(entry.get("edbZipVersion") or entry.get("chocolateyVersion") or entry.get("minor") or "")
        pin_minor = pin_revision = None
        m = re.fullmatch(r"(\d+)\.(\d+)(?:[.-](\d+))?", pin)
        if m:
            pin_minor = int(m.group(2))
            pin_revision = int(m.group(3)) if m.group(3) else None
        row = {"major": major, "pinned": pin, "pinnedMinor": pin_minor,
               "pinnedRevision": pin_revision}
        info = table.get(major)
        if info is None:
            row["status"] = "major-not-in-feed"
            rows.append(row)
            continue
        row["supported"] = info.supported
        row["current"] = info.current
        try:
            resolved = resolve_major(fetcher, major, allow_eol=True, sleep=sleep,
                                     table=table, rss_table=rss_table, source=source)
        except ResolveError as e:
            row["status"] = "resolve-failed"
            row["error"] = str(e)
            rows.append(row)
            continue
        row.update({"latest": resolved.version, "latestMinor": resolved.minor,
                    "latestRevision": resolved.revision,
                    "nextPinSha256": resolved.sha256,
                    "fallbackMinorsBack": resolved.fallback_minors_back})
        if pin_minor is None:
            row["status"] = "pin-unparseable"
        elif resolved.minor > pin_minor:
            row["status"] = "new-minor-available"
        elif resolved.minor < pin_minor:
            row["status"] = "pin-ahead-of-feed"
        elif pin_revision is not None and resolved.revision > pin_revision:
            row["status"] = "new-edb-revision-available"
        elif pin_revision is not None and resolved.revision < pin_revision:
            row["status"] = "pin-revision-ahead"
        else:
            row["status"] = "up-to-date"
        rows.append(row)
    current_major = next((m for m, i in table.items() if i.current), None)
    return {
        "schema": "pgextwin.postgresql-diff/v1",
        "readOnly": True,
        "source": source,
        "checkedAtUtc": datetime.now(timezone.utc).isoformat(),
        "currentMajor": current_major,
        "currentMajorPinned": current_major in pinned_majors if current_major else None,
        "supportedMajors": sorted((m for m, i in table.items() if i.supported),
                                  key=lambda x: int(x) if x.isdigit() else 0),
        "warnings": warnings,
        "rows": rows,
    }


def _emit(obj: dict, receipt_path: str | None) -> None:
    text = json.dumps(obj, indent=2, ensure_ascii=False)
    print(text)
    if receipt_path:
        Path(receipt_path).write_text(text + "\n", encoding="utf-8")


def main(argv=None, fetcher=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    def add_selection(p):
        g = p.add_mutually_exclusive_group()
        g.add_argument("--major", help="PostgreSQL major, e.g. 18")
        g.add_argument("--current", action="store_true",
                       help="current major (local default / detection only)")
        g.add_argument("--supported", action="store_true",
                       help="all supported majors")
        p.add_argument("--allow-eol", action="store_true")
        p.add_argument("--floor-minor", type=int)
        p.add_argument("--override-version", help="full version, e.g. 18.7-4 (beta/RC/pin)")
        p.add_argument("--override-url")
        p.add_argument("--override-sha256")
        p.add_argument("--receipt", help="also write JSON receipt to this path")

    p_resolve = sub.add_parser("resolve", help="resolve only (HEAD + sidecar, no ZIP)")
    add_selection(p_resolve)
    p_dl = sub.add_parser("download", help="resolve, download ZIP, verify SHA256")
    add_selection(p_dl)
    p_dl.add_argument("--dest-dir", required=True)
    p_diff = sub.add_parser("diff", help="read-only diff vs pinned metadata")
    p_diff.add_argument("--metadata", required=True, help="metadata/postgresql.json path")
    p_diff.add_argument("--receipt")

    args = parser.parse_args(argv)
    fetcher = fetcher or UrllibFetcher()
    try:
        if args.command == "diff":
            metadata = json.loads(Path(args.metadata).read_text(encoding="utf-8"))
            _emit(diff_report(fetcher, metadata), args.receipt)
            return 0
        if args.override_version or args.override_url or args.override_sha256:
            resolved = [resolve_override(fetcher, args.override_version,
                                         args.override_url, args.override_sha256)]
        else:
            warnings: list[str] = []
            table, rss_table, source = fetch_major_table(fetcher, warnings)
            if args.supported:
                majors = sorted((m for m, i in table.items() if i.supported),
                                key=lambda x: int(x) if x.isdigit() else 0)
            elif args.current or not args.major:
                majors = [m for m, i in table.items() if i.current]
                if not majors:
                    raise ResolveError("no current major in feed")
            else:
                majors = [str(args.major)]
            resolved = [resolve_major(fetcher, m, allow_eol=args.allow_eol,
                                      floor_minor=args.floor_minor, table=table,
                                      rss_table=rss_table, source=source)
                        for m in majors]
        if args.command == "download":
            for r in resolved:
                path = download_and_verify(fetcher, r, Path(args.dest_dir))
                print(f"downloaded {path}", file=sys.stderr)
        _emit({"schema": "pgextwin.postgresql-resolution/v1",
               "resolved": [r.receipt() for r in resolved]}, args.receipt)
        return 0
    except ResolveError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
