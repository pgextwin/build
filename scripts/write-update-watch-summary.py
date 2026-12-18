#!/usr/bin/env python3
"""Render update-watch results without changing detection or Issue decisions."""

from __future__ import annotations

import argparse
from html import escape
import json
from pathlib import Path


def code(value):
    """Display a value literally on one line in the Actions Markdown summary."""
    if value is None or value == "":
        return "not reported"
    return "<code>" + escape(" ".join(str(value).split()), quote=False) + "</code>"


def render_summary(result, reconcile):
    kind = result.get("kind")
    is_postgresql = kind == "postgresql"
    lines = [
        "## pgextwin update watch",
        "",
        f"- Kind: {code(kind)}",
        f"- Extension: {code(result.get('extension') or ('PostgreSQL' if is_postgresql else None))}",
        f"- Configured upstream: {code(result.get('repository') or ('postgresql.org' if is_postgresql else None))}",
        f"- Final status: {code(result.get('status', 'indeterminate'))}",
        f"- Issue action: {code(reconcile.get('action', 'not-run'))}",
    ]
    if result.get("error"):
        lines.append(f"- Operational error: {code(result['error'])}")
    if is_postgresql:
        for row in sorted(result.get("drift", []), key=lambda x: x["major"]):
            lines.append(
                f"- PostgreSQL {row['major']} metadata drift: "
                f"minor {code(row.get('currentMinor'))} → {code(row.get('officialMinor'))}; "
                f"EOL {code(row.get('currentEol'))} → {code(row.get('officialEol'))}"
            )
        for row in sorted(result.get("newMajors", []), key=lambda x: x["major"]):
            lines.append(
                f"- New stable PostgreSQL major {row['major']} (not yet configured): "
                f"{code(row.get('officialMinor'))}, EOL {code(row.get('officialEol'))}"
            )
        prerelease = result.get("prerelease")
        if prerelease:
            lines.append(
                f"- Pre-release (informational only): PostgreSQL {prerelease['major']} {code(prerelease.get('label'))}"
            )
    else:
        current = result.get("current") or {}
        if result.get("strategy") == "releases-per-postgresql":
            updates = {item["postgresqlMajor"]: item["candidate"] for item in result.get("updates", [])}
            for key, version in sorted(current.items(), key=lambda entry: int(entry[0])):
                major = int(key)
                candidate = updates.get(major)
                label = f"- PostgreSQL {major}: current {code(version.get('ref'))}"
                if candidate:
                    label += f" → candidate {code(candidate.get('ref'))}"
                lines.append(label)
        else:
            candidate = result.get("candidate")
            if current:
                lines.append(f"- Current: {code(current.get('ref'))}")
            if candidate:
                lines.append(f"- Candidate: {code(candidate.get('ref'))}")
        for item in sorted(result.get("informationalCandidates", []), key=lambda x: x["postgresqlMajor"]):
            lines.append(
                f"- PostgreSQL {item['postgresqlMajor']} candidate (informational only): {code(item.get('ref'))}"
            )
    return "\n".join(lines) + "\n"


def read_json(path, missing):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return missing


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--result", required=True)
    parser.add_argument("--reconcile")
    parser.add_argument("--summary", required=True)
    args = parser.parse_args()
    result = read_json(args.result, {
        "status": "indeterminate",
        "error": "Detection produced no result. See the detection step for details.",
    })
    reconcile = read_json(args.reconcile, {}) if args.reconcile else {}
    with open(args.summary, "a", encoding="utf-8") as summary:
        summary.write(render_summary(result, reconcile))


if __name__ == "__main__":
    main()
