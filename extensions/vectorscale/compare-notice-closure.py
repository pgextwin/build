#!/usr/bin/env python3
"""Compare actual generated license texts and crate identities, not runner paths."""
import collections
import hashlib
import json
import re
import sys
from pathlib import Path

HEADER = re.compile(rb"^([A-Za-z0-9.+-]+) (\[.*\]|\{.*\})\r?\n?$")


def closure(raw):
    rows = []
    previous = None
    text = []
    for line in raw.splitlines(keepends=True):
        match = HEADER.match(line)
        data = None
        if match:
            try:
                data = json.loads(match[2])
                data = data if isinstance(data, list) else [data]
                if not data or not all(isinstance(x, dict) and isinstance(x.get("crate"), dict) for x in data):
                    data = None
            except (ValueError, TypeError):
                data = None
        if data is None:
            if previous is None:
                raise ValueError("NOTICE has unexpected preamble")
            text.append(line)
            continue
        if previous is not None:
            rows.append((*previous, hashlib.sha256(b"".join(text)).hexdigest()))
        # Local crate IDs embed runner paths, like manifest_path and target src_path.
        # Use the exact public crate name/version/source and keep multiplicity.
        ids = tuple(sorted((x["crate"]["name"], x["crate"]["version"], x["crate"]["source"] or "local") for x in data))
        previous, text = (match[1], ids), []
    if previous is not None:
        rows.append((*previous, hashlib.sha256(b"".join(text)).hexdigest()))
    if not rows:
        raise ValueError("No generated license bodies")
    return collections.Counter(rows)


def main():
    a, b = (closure(Path(p).read_bytes()) for p in sys.argv[1:])
    if a != b:
        raise SystemExit("Generated dependency license text/identity differs from the persistent NOTICE")
    print("dependency license text and crate-identity closure matched:", sum(a.values()))


if __name__ == "__main__":
    main()
