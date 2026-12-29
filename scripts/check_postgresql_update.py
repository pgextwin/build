#!/usr/bin/env python3
"""Warn-only PostgreSQL update check for staging CI.

Owner decision 2026-12-29: the pre-batch PostgreSQL update check runs
in CI as a warning instead of a manual check. This reuses the existing
read-only diff (scripts/resolve_postgresql.py, versions.json +
versions.rss cross-check) against metadata/postgresql.json pins for
PG15-19. It never updates pins and never fails the build: differences
minor-version differences are emitted as GitHub Actions warnings plus a
step-summary section; EDB revision-only differences (same minor, e.g.
pinned 18.7.1 vs latest 18.7-4) are step-summary information only, with
no warning, so they do not become constant noise. Any check failure is
also only a warning (exit 0).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    import resolve_postgresql
except Exception:  # pragma: no cover - import failure must not fail CI
    resolve_postgresql = None

MAJORS = {15, 16, 17, 18, 19}
WARNING_STATUSES = {"new-minor-available"}
INFO_STATUSES = {"new-edb-revision-available"}


def _lines(report: dict, statuses: set[str]) -> list[str]:
    lines = []
    for row in report.get("rows", []):
        try:
            major = int(row.get("major"))
        except (TypeError, ValueError):
            continue
        if major not in MAJORS or row.get("status") not in statuses:
            continue
        lines.append(
            f"PostgreSQL {major}: pinned {row.get('pinned')} -> "
            f"latest {row.get('latest')} ({row['status']})"
        )
    return lines


def warning_lines(report: dict) -> list[str]:
    """'pinned -> latest' lines only when the minor version differs."""
    return _lines(report, WARNING_STATUSES)


def info_lines(report: dict) -> list[str]:
    """EDB revision-only differences: summary information, no warning."""
    return _lines(report, INFO_STATUSES)


def _write_summary(summary_path: str | None, heading: str, lines: list[str]) -> None:
    if not summary_path:
        return
    with open(summary_path, "a", encoding="utf-8") as fh:
        fh.write(f"\n### {heading}\n\n")
        for line in lines:
            fh.write(f"- {line}\n")


def main(argv=None, diff_fn=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--metadata", default="metadata/postgresql.json")
    parser.add_argument(
        "--summary", default=os.environ.get("GITHUB_STEP_SUMMARY") or None
    )
    args = parser.parse_args(argv)
    try:
        if diff_fn is not None:
            report = diff_fn()
        else:
            if resolve_postgresql is None:
                raise RuntimeError("resolve_postgresql module unavailable")
            metadata = json.loads(Path(args.metadata).read_text(encoding="utf-8"))
            report = resolve_postgresql.diff_report(
                resolve_postgresql.UrllibFetcher(), metadata
            )
        lines = warning_lines(report)
        infos = info_lines(report)
    except Exception as exc:  # warn-only: never fail the build
        message = f"PostgreSQL update check could not complete: {exc}"
        print(f"::warning title=PostgreSQL update check failed::{message}")
        _write_summary(args.summary, "PostgreSQL update check", [message])
        return 0
    failed = [f"PostgreSQL {row.get('major')}: {row.get('status')}" for row in report.get("rows", []) if row.get("status") in {"resolve-failed", "major-not-in-feed", "pin-unparseable"}]
    if failed:
        for line in failed:
            print(f"::warning title=PostgreSQL update check incomplete::{line}")
        _write_summary(args.summary, "PostgreSQL update check incomplete", failed)
    if lines:
        for line in lines:
            print(f"::warning title=PostgreSQL update available::{line}")
        _write_summary(
            args.summary,
            "PostgreSQL update available (pinned -> latest)",
            lines,
        )
    elif not failed:
        print("PostgreSQL PG15-19 pins are up to date with the latest minors.")
        _write_summary(
            args.summary,
            "PostgreSQL update check",
            ["PG15-19 pins are up to date with the latest minors."],
        )
    if infos:
        for line in infos:
            print(f"PostgreSQL EDB revision differs (information only): {line}")
        _write_summary(
            args.summary,
            "PostgreSQL EDB revision differs (information only)",
            infos,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
