#!/usr/bin/env python3
"""Fetch one pinned supply archive for a single build slot.

The archive is downloaded from its fixed official origin in the same
workflow run that consumes it, checked against the pinned byte length
and SHA-256 below, and then passed to the existing local-original
verifier for its kind. The caller passes the resulting path to
invoke-central-build.ps1 and removes the archive after the build.
No other origin, version, or fallback is used.
"""
import argparse
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys
import urllib.request

SPECS = {
    "winflex": {
        "filename": "win_flex_bison-2.5.24.zip",
        "url": "https://github.com/lexxmark/winflexbison/releases/download/v2.5.24/win_flex_bison-2.5.24.zip",
        "bytes": 1042625,
        "sha256": "39c6086ce211d5415500acc5ed2d8939861ca1696aee48909c7f6daf5122b505",
        "parameter": "PinnedWinFlexArchivePath",
        "verifier": ["verify-winflex-local-original.py"],
    },
    "pg-core:15.20": {
        "filename": "postgresql-15.20.tar.bz2",
        "url": "https://ftp.postgresql.org/pub/source/v15.20/postgresql-15.20.tar.bz2",
        "bytes": 23930664,
        "sha256": "30e65cbbb771a39b553ed2df7e65622e65647aed55dbc19bd0fe853ff0a08442",
        "parameter": "PinnedPgCoreSourceArchivePath",
        "verifier": ["verify-final-local-tar-original.py", "--kind", "pg-core", "--pg-version", "15.20"],
    },
    "pg-core:16.16": {
        "filename": "postgresql-16.16.tar.bz2",
        "url": "https://ftp.postgresql.org/pub/source/v16.16/postgresql-16.16.tar.bz2",
        "bytes": 25628437,
        "sha256": "9d5cd8633043b75740d5d59749c6b7365e6aeb53c47098b1a5e80bb18f87881a",
        "parameter": "PinnedPgCoreSourceArchivePath",
        "verifier": ["verify-final-local-tar-original.py", "--kind", "pg-core", "--pg-version", "16.16"],
    },
    "pg-core:18.7": {
        "filename": "postgresql-18.7.tar.gz",
        "url": "https://ftp.postgresql.org/pub/source/v18.7/postgresql-18.7.tar.gz",
        "bytes": 30399584,
        "sha256": "19c2dc7d8520e10532d082b43c36c4d2dcc6cd9e40506c6f598e7338f84bbde7",
        "parameter": "PinnedPgCoreSourceArchivePath",
        "verifier": ["verify-final-local-tar-original.py", "--kind", "pg-core", "--pg-version", "18.7"],
    },
    "curl": {
        "filename": "curl-8.24.0.tar.gz",
        "url": "https://github.com/curl/curl/releases/download/curl-8_24_0/curl-8.24.0.tar.gz",
        "bytes": 4534211,
        "sha256": "879678355aba249bff88332d297dae28c606dbd435720faa52d166c2abf15ef4",
        "parameter": "PinnedCurlSourceArchivePath",
        "verifier": ["verify-final-local-tar-original.py", "--kind", "curl"],
    },
}


def supply_key(extension, pg_major):
    if pg_major not in (15, 16, 17, 18, 19):
        raise ValueError("unsupported PostgreSQL major: %r" % (pg_major,))
    if extension == "pg_tle":
        return "winflex"
    if extension == "pg_hint_plan":
        if pg_major == 15:
            return "pg-core:15.20"
        if pg_major == 16:
            return "pg-core:16.16"
        return "winflex"
    if extension == "pg_statsinfo" and pg_major == 18:
        return "pg-core:18.7"
    if extension == "http":
        return "curl"
    raise ValueError("no pinned supply archive for extension: %r" % (extension,))


def download_once(spec, path):
    curl = shutil.which("curl") or shutil.which("curl.exe")
    if curl:
        result = subprocess.run(
            [curl, "--fail", "--location", "--silent", "--show-error",
             "--retry", "3", "--connect-timeout", "30", "--max-time", "600",
             "--output", str(path), spec["url"]],
            capture_output=True,
            text=True,
            timeout=660,
        )
        if result.returncode != 0:
            raise RuntimeError("pinned supply download failed: " + result.stderr.strip()[-500:])
        data = path.read_bytes()
        if len(data) != spec["bytes"] or hashlib.sha256(data).hexdigest() != spec["sha256"]:
            raise RuntimeError(
                "pinned supply archive identity mismatch: %d bytes sha256 %s"
                % (len(data), hashlib.sha256(data).hexdigest())
            )
        return
    request = urllib.request.Request(
        spec["url"],
        headers={"User-Agent": "pgextwin-pinned-supply", "Accept-Encoding": "identity"},
    )
    count = 0
    digest = hashlib.sha256()
    with urllib.request.urlopen(request, timeout=300) as response:
        if response.status != 200:
            raise RuntimeError("pinned supply origin returned HTTP %s" % response.status)
        length = response.headers.get("Content-Length")
        if length is not None and int(length) != spec["bytes"]:
            raise RuntimeError("pinned supply origin length mismatch: %s" % length)
        with path.open("xb") as target:
            while True:
                chunk = response.read(262144)
                if not chunk:
                    break
                count += len(chunk)
                if count > spec["bytes"]:
                    raise RuntimeError("pinned supply archive exceeds pinned size")
                digest.update(chunk)
                target.write(chunk)
    if count != spec["bytes"] or digest.hexdigest() != spec["sha256"]:
        raise RuntimeError(
            "pinned supply archive identity mismatch: %d bytes sha256 %s"
            % (count, digest.hexdigest())
        )


def fetch(spec, dest_dir):
    dest_dir.mkdir(parents=True, exist_ok=False)
    path = dest_dir / spec["filename"]
    try:
        # A truncated transfer is retried from the same fixed origin; the
        # pinned length and SHA-256 must still match exactly.
        last_error = None
        for _attempt in range(3):
            try:
                download_once(spec, path)
                break
            except Exception as error:
                last_error = error
                path.unlink(missing_ok=True)
        else:
            raise last_error
        verifier = pathlib.Path(__file__).resolve().parent / spec["verifier"][0]
        result = subprocess.run(
            [sys.executable, str(verifier), "--original", str(path), *spec["verifier"][1:]],
            capture_output=True,
            text=True,
            timeout=600,
        )
        if result.returncode != 0:
            raise RuntimeError("pinned supply verifier failed: " + result.stderr.strip()[-500:])
        print(result.stdout.strip())
    except BaseException:
        path.unlink(missing_ok=True)
        raise
    return path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--extension", required=True)
    parser.add_argument("--pg-major", type=int, required=True)
    parser.add_argument("--dest-dir", type=pathlib.Path, required=True)
    args = parser.parse_args()

    key = supply_key(args.extension, args.pg_major)
    spec = SPECS[key]
    path = fetch(spec, args.dest_dir)
    receipt = {
        "extension": args.extension,
        "pgMajor": args.pg_major,
        "key": key,
        "filename": spec["filename"],
        "origin": spec["url"],
        "bytes": spec["bytes"],
        "sha256": spec["sha256"],
        "parameter": spec["parameter"],
    }
    print("PGEXTWIN_PINNED_SUPPLY_RECEIPT " + json.dumps(receipt, sort_keys=True))
    github_env = os.environ.get("GITHUB_ENV")
    if github_env:
        with open(github_env, "a", encoding="utf-8") as env_file:
            env_file.write("PGEXTWIN_PINNED_SUPPLY_PATH=%s\n" % path)
            env_file.write("PGEXTWIN_PINNED_SUPPLY_PARAMETER=%s\n" % spec["parameter"])
            env_file.write("PGEXTWIN_PINNED_SUPPLY_KEY=%s\n" % key)
    return 0


if __name__ == "__main__":
    sys.exit(main())
