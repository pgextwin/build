#!/usr/bin/env python3
"""Check a delivered exact source archive locally. No download/extraction/execution."""
import argparse
import hashlib
import json
import pathlib
import re
import stat
import tarfile

PG_SHA = {
    "14.24": "a7fa7ed3d558172355f51406097a7bd4f6b473be80f311ef7cda96bf383d8897",
    "15.19": "e1a64a87a46b825b88c082e4518161a47aab53c45694964f8ba1df28f7859f89",
    "15.20": "30e65cbbb771a39b553ed2df7e65622e65647aed55dbc19bd0fe853ff0a08442",
    "16.15": "c1575341fa7bd40f5274ea465b34390f4dc64cdd0770af327005caaeb9f6b7ed",
    "16.16": "9d5cd8633043b75740d5d59749c6b7365e6aeb53c47098b1a5e80bb18f87881a",
}
CURL_SHA = "879678355aba249bff88332d297dae28c606dbd435720faa52d166c2abf15ef4"
COPYING_SHA = "82f2f4427d6545ee5aaac4f0b80428da6cc8ba41c2cf5da3a03680ec327b9681"

def need(ok, code):
    if not ok:
        raise ValueError(code)

def identity(kind, pg_version):
    if kind == "curl":
        need(not pg_version, "UNEXPECTED_PG_VERSION")
        return ("curl-8.24.0.tar.gz", "curl-8.24.0", CURL_SHA, "r:gz",
                {"COPYING": COPYING_SHA, "CMakeLists.txt": None})
    # The existing pg_statsinfo PG18 candidate uses this exact official gzip
    # archive and the named pgport/pgcommon members. No other selector is widened.
    if kind == "pg-core" and pg_version == "18.7":
        data = (pathlib.Path(__file__).resolve().parents[1] / "extensions/pg_statsinfo/pg18-members.json").read_bytes().replace(b"\r\n", b"\n")
        need(hashlib.sha256(data).hexdigest() == "d9a3dc82c9844e3780f4f88eab1bd0860db810567b8228482acfeb62d4fa367c", "PG18_MEMBER_PIN")
        required = json.loads(data)
        return ("postgresql-18.7.tar.gz", "postgresql-18.7", "19c2dc7d8520e10532d082b43c36c4d2dcc6cd9e40506c6f598e7338f84bbde7", "r:gz", required)
    need(kind == "pg-core" and pg_version in PG_SHA, "UNREVIEWED_SOURCE_VERSION")
    root = "postgresql-" + pg_version
    if int(pg_version.split(".")[0]) <= 15:
        required = {"src/backend/utils/misc/queryjumble.c": None}
    else:
        required = {f"src/backend/nodes/{member}": None for member in (
            "queryjumblefuncs.c", "queryjumblefuncs.funcs.c", "queryjumblefuncs.switch.c")}
    return root + ".tar.bz2", root, PG_SHA[pg_version], "r:bz2", required

def sha_stream(f):
    h = hashlib.sha256()
    count = 0
    while True:
        b = f.read(1024 * 1024)
        if not b:
            break
        count += len(b)
        h.update(b)
    return {"bytes": count, "sha256": h.hexdigest()}

def no_reparse(p):
    s = p.lstat()
    return (not stat.S_ISLNK(s.st_mode) and
            not (getattr(s, "st_file_attributes", 0) & 0x400))

def check_original(path, kind, pg_version=""):
    name, root, expected, mode, required = identity(kind, pg_version)
    need(path.is_absolute() and path.name == name, "ORIGINAL_FULL_PATH_AND_NAME")
    need(all(no_reparse(p) for p in (path, *path.parents)), "ORIGINAL_REPARSE_COMPONENT")
    s = path.lstat()
    need(stat.S_ISREG(s.st_mode) and s.st_size > 0, "ORIGINAL_NOT_REGULAR")
    with path.open("rb") as f:
        archive = sha_stream(f)
        need(archive["bytes"] == s.st_size and archive["sha256"] == expected,
             "ORIGINAL_SHA256_OR_SIZE")
        f.seek(0)
        seen = set()
        evidence = {}
        with tarfile.open(fileobj=f, mode=mode) as tar:
            for member in tar:
                n = member.name.rstrip("/") if member.isdir() else member.name
                parts = n.split("/")
                need(parts[0] == root and all(part not in ("", ".", "..") for part in parts)
                     and not any(c in n for c in '\\:*?"<>|\x00')
                     and all(ord(c) >= 32 and ord(c) != 127 for c in n),
                     "ARCHIVE_UNSAFE_PATH")
                # Exact pinned tar must still have a unique Windows-extractable roster.
                folded = n.casefold()
                need(folded not in seen, "ARCHIVE_DUPLICATE_WINDOWS_PATH")
                seen.add(folded)
                need(member.isdir() or member.isfile(), "ARCHIVE_SPECIAL_MEMBER")
                rel = n[len(root)+1:]
                if rel in required:
                    need(member.isfile() and member.size > 0, "REQUIRED_MEMBER_NOT_REGULAR")
                    data = tar.extractfile(member)
                    need(data is not None, "REQUIRED_MEMBER_NOT_READABLE")
                    with data:
                        actual = sha_stream(data)
                    need(actual["bytes"] == member.size, "REQUIRED_MEMBER_SIZE")
                    if required[rel]:
                        need(actual["sha256"] == required[rel], "REQUIRED_MEMBER_SHA256")
                    evidence[rel] = actual
        need(set(evidence) == set(required), "REQUIRED_MEMBER_MISSING")
        f.seek(0)
        need(sha_stream(f) == archive, "ORIGINAL_CHANGED_DURING_CHECK")
    return {"status": "LOCAL_SOURCE_STATIC_IDENTITY_ONLY", "kind": kind,
            "pgVersion": pg_version or None, "archiveName": name, "archive": archive,
            "requiredMembers": evidence, "memberCount": len(seen),
            "executed": False, "formalBindingCount": 0}

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--original", type=pathlib.Path, required=True)
    p.add_argument("--kind", choices=("curl", "pg-core"), required=True)
    p.add_argument("--pg-version", default="")
    a = p.parse_args()
    try:
        print(json.dumps(check_original(a.original, a.kind, a.pg_version), sort_keys=True))
    except (OSError, ValueError, tarfile.TarError, EOFError):
        # No caller path, archive text, or tar member contents in diagnostic logs.
        raise SystemExit("HOLD_LOCAL_SOURCE_STATIC_IDENTITY") from None

if __name__ == "__main__":
    main()
