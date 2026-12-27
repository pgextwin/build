#!/usr/bin/env python3
"""Select the reviewed same-Run EDB -4 SDK for affected pg_tle and RUM revisions."""
import argparse
import hashlib
import json
import os
import pathlib
import re
import shutil
import stat
import subprocess
import urllib.request
import zipfile

# Same original filenames and entry counts as #722 host-original-lock.
ENTRIES = {15: 21876, 16: 21980, 18: 22285, 19: 4527}
VERSIONS = {15: "15.20", 16: "16.16", 18: "18.7", 19: "19.0"}
ORIGIN = "https://get.enterprisedb.com/postgresql/"
MEMBERS = {"postgresExe": "bin/postgres.exe", "importLibrary": "lib/postgres.lib"}
TOOLS = ("bin/postgres.exe", "bin/pg_config.exe", "bin/initdb.exe", "bin/pg_ctl.exe",
         "bin/pg_isready.exe", "bin/psql.exe", "include/server/postgres.h",
         "lib/postgres.lib", "share/extension/plpgsql.control")

def need(ok, why):
    if not ok:
        raise ValueError(why)

def fact(path):
    need(path.is_file() and not path.is_symlink(), "SDK_MEMBER_MISSING")
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return {"bytes": path.stat().st_size, "sha256": digest.hexdigest()}

def selected(lock, major):
    need(major in ENTRIES and lock["schema"] == "pgextwin.final-ten-adapter-input-lock/v1",
         "SDK_ROUTE_SCOPE")
    row = lock["pgSdk"][str(major)]
    need(row["version"] == VERSIONS[major] and
         row["releaseFilename"] == f"postgresql-{VERSIONS[major]}-4-windows-x64-binaries.zip",
         "SDK_REVIEWED_REVISION")
    return row

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

def get_archive(row, target):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    url = ORIGIN + row["releaseFilename"]
    request = urllib.request.Request(url, headers={"Accept": "application/octet-stream",
                                                  "User-Agent": "pgextwin-pinned-sdk"})
    count = 0
    digest = hashlib.sha256()
    with opener.open(request, timeout=60) as response, target.open("xb") as out:
        need(response.status == 200, "SDK_HTTP_STATUS")
        length = response.headers.get("Content-Length")
        if length is not None:
            need(int(length) == row["archiveBytes"], "SDK_HTTP_LENGTH")
        for chunk in iter(lambda: response.read(1024 * 1024), b""):
            count += len(chunk)
            need(count <= row["archiveBytes"], "SDK_DOWNLOAD_BOUND")
            digest.update(chunk)
            out.write(chunk)
    need(count == row["archiveBytes"] and digest.hexdigest() == row["archiveSha256"],
         "SDK_ARCHIVE_IDENTITY")

def checked_entries(z, entries):
    # Existing #722 pgport SDK extraction checks, not a new formal gate.
    all_entries = z.infolist()
    need(len(all_entries) == entries and sum(e.file_size for e in all_entries) <= 6 * 1024**3,
         "SDK_ENTRY_ROSTER")
    seen = {}
    for e in all_entries:
        name = e.filename.rstrip("/") if e.is_dir() else e.filename
        parts = name.split("/")
        need(parts[0] == "pgsql" and all(p and p not in (".", "..") and not p.endswith((".", " ")) for p in parts)
             and not any(c in name for c in '\\:*?"<>|\0')
             and all(ord(c) >= 32 and ord(c) != 127 for c in name), "SDK_MEMBER_PATH")
        k = name.casefold()
        need(k not in seen, "SDK_MEMBER_DUPLICATE")
        seen[k] = e.is_dir()
        kind = stat.S_IFMT((e.external_attr >> 16) & 0xffff)
        need(not e.flag_bits & 1 and kind in ((0, stat.S_IFDIR) if e.is_dir() else (0, stat.S_IFREG)),
             "SDK_MEMBER_TYPE")
    for key in seen:
        parts = key.split("/")
        need(all(seen.get("/".join(parts[:i]), True) for i in range(1, len(parts))), "SDK_MEMBER_COLLISION")
    return all_entries

def observe(root):
    return {field: fact(root / member) for field, member in MEMBERS.items()}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pg-major", type=int, required=True, choices=sorted(ENTRIES))
    parser.add_argument("--prior", type=pathlib.Path, required=True)
    parser.add_argument("--lock", type=pathlib.Path, required=True)
    parser.add_argument("--owned", type=pathlib.Path, required=True)
    parser.add_argument("--test-port", type=int, required=True)
    args = parser.parse_args()
    lock = json.loads(args.lock.read_text(encoding="utf-8"))
    row = selected(lock, args.pg_major)
    extension = lock["extension"]
    need(extension in ("pg_tle", "rum"), "SDK_ROUTE_SCOPE")
    marker = "PGEXTWIN_" + extension.upper() + "_SDK"
    need(1024 <= args.test_port < 49152, "SDK_PORT_SCOPE")
    # Record *both* actual old members prior to changing SDK input; no paths emitted.
    old = observe(args.prior)
    print(marker + "_PREVIOUS " + json.dumps({"major": args.pg_major, "actual": old,
          "expected": {k: row[k] for k in MEMBERS}, "matches": {k: old[k] == row[k] for k in MEMBERS}},
          sort_keys=True), flush=True)
    args.owned.mkdir(parents=True, exist_ok=False)
    archive = args.owned / row["releaseFilename"]
    root = args.owned / "pgsql"
    try:
        get_archive(row, archive)
        with zipfile.ZipFile(archive) as z:
            for e in checked_entries(z, ENTRIES[args.pg_major]):
                path = args.owned.joinpath(*e.filename.rstrip("/").split("/"))
                if e.is_dir():
                    path.mkdir(parents=True, exist_ok=True)
                else:
                    path.parent.mkdir(parents=True, exist_ok=True)
                    with path.open("xb") as dst, z.open(e) as src:
                        shutil.copyfileobj(src, dst)
        need(fact(archive) == {"bytes": row["archiveBytes"], "sha256": row["archiveSha256"]},
             "SDK_POST_EXTRACT_REHASH")
        new = observe(root)
        need(all(new[k] == row[k] for k in MEMBERS), "SDK_MEMBER_IDENTITY")
        need(all((root / p).is_file() for p in TOOLS), "SDK_REQUIRED_COMPONENT")
        version = subprocess.run([str(root / "bin/pg_config.exe"), "--version"], capture_output=True,
                                 text=True, check=True).stdout.strip()
        need(version == "PostgreSQL " + row["version"], "SDK_VERSION_MISMATCH")
        archive.unlink()
        need(not archive.exists(), "SDK_ORIGINAL_CLEANUP")
        with open(os.environ["GITHUB_ENV"], "a", encoding="utf-8") as env:
            env.write(f"PGROOT={root}\nPGPORT={args.test_port}\nPGEXTWIN_OWNED_PG_TLE_SDK={args.owned}\n")
        with open(os.environ["GITHUB_PATH"], "a", encoding="utf-8") as path:
            path.write(str(root / "bin") + "\n")
        print(marker + "_SELECTED " + json.dumps({"major": args.pg_major,
              "origin": ORIGIN + row["releaseFilename"], "archiveBytes": row["archiveBytes"],
              "archiveSha256": row["archiveSha256"], "actual": new, "version": version,
              "oldMemberMatches": {k: old[k] == row[k] for k in MEMBERS}, "originalDeleted": True},
              sort_keys=True), flush=True)
    except BaseException:
        shutil.rmtree(args.owned)
        raise
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
