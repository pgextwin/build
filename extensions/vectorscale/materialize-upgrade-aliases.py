#!/usr/bin/env python3
"""Materialize fixed upstream SQL symlink aliases in an owned checkout."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import subprocess

SOURCE = "9d9851ce9966f01cdbbdc80e510d4938e3cd26bf"
PREFIX = "pgvectorscale/sql/"


def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args])


def materialize(root):
    root = root.resolve()
    if git(root, "rev-parse", "HEAD").decode().strip() != SOURCE:
        raise ValueError("fixed vectorscale source commit differs")
    entries = {}
    for row in git(root, "ls-tree", "-r", "-z", "HEAD", PREFIX.rstrip("/")).split(b"\0"):
        if not row:
            continue
        meta, name = row.split(b"\t", 1)
        mode, kind, digest = meta.decode().split()
        entries[name.decode()] = (mode, kind, digest)
    aliases = {path: entry for path, entry in entries.items() if entry[0] == "120000"}
    if len(aliases) != 58:
        raise ValueError("fixed SQL alias count differs")
    plans = []
    counts = {"symlinkCheckout": 0, "pointerCheckout": 0}
    for path, (_, _, digest) in sorted(aliases.items()):
        alias_name = PurePosixPath(path).name
        if not re.fullmatch(r"vectorscale--[0-9.]+--[0-9.]+\.sql", alias_name):
            raise ValueError("unexpected fixed SQL alias name")
        pointer = git(root, "cat-file", "blob", digest)
        target = pointer.decode("ascii")
        if not re.fullmatch(r"vectorscale--[0-9.]+--[0-9.]+\.sql", target):
            raise ValueError("nonlocal SQL alias target")
        target_path = PREFIX + target
        target_entry = entries.get(target_path)
        if not target_entry or target_entry[:2] != ("100644", "blob"):
            raise ValueError("SQL alias does not target a fixed ordinary file")
        raw = git(root, "cat-file", "blob", target_entry[2])
        actual = root / target_path
        if not actual.is_file() or actual.is_symlink() or actual.read_bytes() != raw:
            raise ValueError("fixed SQL alias target worktree mismatch")
        alias = root / path
        if alias.is_symlink():
            if alias.readlink().as_posix() != target or alias.read_bytes() != raw:
                raise ValueError("fixed SQL symlink checkout mismatch")
            counts["symlinkCheckout"] += 1
        elif alias.is_file() and alias.read_bytes() == pointer:
            counts["pointerCheckout"] += 1
        else:
            raise ValueError("fixed SQL alias preimage is neither symlink nor Git pointer")
        plans.append((alias, path, raw))
    # Validate the whole fixed set before changing scratch. Never follow the alias for writing.
    observed = hashlib.sha256()
    for alias, path, raw in plans:
        if alias.is_symlink():
            alias.unlink()
        alias.write_bytes(raw)
        if alias.is_symlink() or alias.read_bytes() != raw:
            raise ValueError("materialized SQL alias mismatch")
        observed.update(path.encode() + b"\0" + hashlib.sha256(raw).digest())
    return {"aliasesMaterialized": len(plans), **counts, "pathByteDigest": observed.hexdigest(),
            "sourceCommit": SOURCE, "actualOldBinaryUpgrade": False}


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--source", required=True, type=Path)
    p.add_argument("--result", required=True, type=Path)
    a = p.parse_args()
    if a.result.exists():
        raise ValueError("result already exists")
    a.result.write_text(json.dumps(materialize(a.source), indent=2) + "\n", encoding="utf-8")
