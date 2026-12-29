#!/usr/bin/env python3
"""Build the MPL corresponding source ZIP from the pinned Git tree and actual recipe."""
import argparse
import hashlib
import subprocess
import zipfile
from pathlib import Path, PurePosixPath

COMMIT = "a1632a27e8de149c5bad4a40e11d0c4a8db41804"
TREE = "1a6d44954a01b37cf101ae681d62008bb20b511c"
ROOT = "pg_uuidv7-1.8.0/"
ADDITIONS = (
    "adapter.ps1", "build-source-bundle.py", "extension.json",
    "windows-clock-shim.h", "licenses/NOTICE", "licenses/MODIFICATIONS.md",
    "tests/smoke-test.ps1", "tests/smoke.sql", "tests/test-contract.json",
)
BLOBS = {
    "LICENSE": "a612ad9813b006ce81d1ee438dd784da99a54007",
    "pg_uuidv7.c": "9593999d6fae35ea3aff959e4c7742ef60442b7c",
    "pg_uuidv7.control": "0b129591d162deee25384b91f81582cab5ece80b",
    "sql/pg_uuidv7--1.8.sql": "9a553cb86a18f4db519c7d417e2d642ae6953591",
}


def blob_id(content):
    return hashlib.sha1(b"blob " + str(len(content)).encode() + b"\0" + content).hexdigest()


def git_bytes(repo, *args):
    return subprocess.check_output(["git", "--no-replace-objects", "-C", str(repo), *args])


def upstream_entries(repo, git=git_bytes):
    if git(repo, "rev-parse", "HEAD").decode().strip() != COMMIT:
        raise ValueError("Unexpected upstream commit")
    if git(repo, "rev-parse", "HEAD^{tree}").decode().strip() != TREE:
        raise ValueError("Unexpected upstream tree")
    # Using blobs directly includes hidden tracked paths and never collects
    # untracked runner files, credentials, output objects or the .git directory.
    entries = {}
    for row in git(repo, "ls-tree", "-rz", "--full-tree", COMMIT).split(b"\0"):
        if not row:
            continue
        meta, raw_path = row.split(b"\t", 1)
        mode, typ, oid = meta.decode("ascii").split()
        name = raw_path.decode("utf-8")
        path = PurePosixPath(name)
        if (typ != "blob" or mode not in ("100644", "100755")
                or path.is_absolute() or str(path) != name or ".." in path.parts
                or "\\" in name or ".git" in path.parts or path.parts[0] == "pgextwin"
                or name in entries):
            raise ValueError(f"Unsupported upstream member: {name}")
        data = git(repo, "cat-file", "blob", oid)
        if blob_id(data) != oid:
            raise ValueError(f"Git blob mismatch: {name}")
        entries[name] = (int(mode, 8), data)
    if any(name not in entries or blob_id(entries[name][1]) != oid
           for name, oid in BLOBS.items()):
        raise ValueError("Expected LICENSE/C/control/SQL blob identities differ")
    return entries


def write_bundle(output, upstream, additions):
    entries = dict(upstream)
    if set(additions) != set(ADDITIONS):
        raise ValueError("Source recipe inventory differs")
    for name, data in additions.items():
        dest = "pgextwin/" + (name.removeprefix("licenses/") if name.startswith("licenses/") else name)
        if dest in entries:
            raise ValueError(f"Source recipe collides: {dest}")
        entries[dest] = (0o100644, data)
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, (mode, data) in sorted(entries.items()):
            info = zipfile.ZipInfo(ROOT + name, (1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = mode << 16
            archive.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED)
    return len(entries)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--upstream", type=Path, required=True)
    p.add_argument("--extension-root", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    additions = {n: (a.extension_root / n).read_bytes() for n in ADDITIONS}
    count = write_bundle(a.output, upstream_entries(a.upstream), additions)
    print(f"Corresponding source ZIP: {count} tracked/blob and exact recipe files")


if __name__ == "__main__":
    main()
