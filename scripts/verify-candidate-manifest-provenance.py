#!/usr/bin/env python3
"""Pre-verify candidate PR manifest Git blob provenance against current main (P1-4).

Detects manifest Git blob drift between a merged candidate PR and current `main`
(e.g., TimescaleDB PR #981 whose `extensions/timescaledb/extension.json` blob
125717c6... was subsequently modified by #1008 to 70903a49...) before signing or
publication runs, and verifies TimescaleDB Apache-only / TSL-rejection invariants.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SHA40 = re.compile(r"^[0-9a-f]{40}$")


def _git(repo: Path, *args: str) -> str:
    res = subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
    )
    return res.stdout.strip()


def resolve_manifest_blob(repo: Path, rev: str, extension: str) -> str:
    rel = f"extensions/{extension}/extension.json"
    sha = _git(repo, "rev-parse", f"{rev}:{rel}")
    if not SHA40.fullmatch(sha):
        raise ValueError(f"Invalid Git blob SHA for {rev}:{rel}: {sha!r}")
    return sha


def list_intervening_commits(repo: Path, merge_commit: str, main_ref: str, extension: str) -> list[dict[str, str]]:
    rel = f"extensions/{extension}/extension.json"
    out = _git(repo, "log", "--format=%H\t%s", f"{merge_commit}..{main_ref}", "--", rel)
    commits: list[dict[str, str]] = []
    for line in out.splitlines():
        if not line.strip():
            continue
        sha, _, subject = line.partition("\t")
        commits.append({"sha": sha, "subject": subject})
    return commits


def verify_timescaledb_tsl_rejection(repo: Path) -> dict[str, Any]:
    adapter_path = repo / "extensions/timescaledb/adapter.ps1"
    smoke_path = repo / "extensions/timescaledb/tests/smoke-test.ps1"
    ext_path = repo / "extensions/timescaledb/extension.json"

    adapter = adapter_path.read_text(encoding="utf-8")
    smoke = smoke_path.read_text(encoding="utf-8")
    ext_doc = json.loads(ext_path.read_text(encoding="utf-8"))

    checks = {
        "cmakeApacheOnlyFlag": '"-DAPACHE_ONLY:BOOL=ON"' in adapter,
        "cmakeCacheApacheOnlyGuard": "CMakeCache.txt did not confirm APACHE_ONLY=ON" in adapter,
        "buildTreeZeroTslGuard": "TSL build artifacts were unexpectedly produced under APACHE_ONLY=1" in adapter,
        "stageZeroTslGuard": "TSL files must never be staged in BuildOutputDir" in adapter,
        "smokeZeroTslBinaryGuard": "Unexpected TSL binaries present in PgRoot/lib" in smoke,
        "smokeRuntimeTslCompressionRejected": "TSL compression feature was unexpectedly permitted in Apache-only build" in smoke,
        "licenseApachePinned": any(
            f.get("upstreamPath") == "LICENSE-APACHE"
            for f in (ext_doc.get("license") or {}).get("files", [])
        ),
    }
    return {
        "verified": all(checks.values()),
        "checks": checks,
    }


def evaluate_provenance(
    *,
    extension: str,
    pr_blob: str,
    merged_blob: str,
    main_blob: str,
    intervening_commits: list[dict[str, str]],
    tsl_check: dict[str, Any] | None = None,
) -> dict[str, Any]:
    for label, val in (("pr_blob", pr_blob), ("merged_blob", merged_blob), ("main_blob", main_blob)):
        if not SHA40.fullmatch(val):
            raise ValueError(f"Invalid {label}: {val!r}")

    pr_matches_merged = (pr_blob == merged_blob)
    merged_matches_main = (merged_blob == main_blob)
    all_match = pr_matches_merged and merged_matches_main

    if all_match:
        status = "MATCH"
        remediation = "PROCEED_ELIGIBLE"
        reason = "PR, merged commit, and current main share the exact same extension.json Git blob."
    else:
        status = "BLOB_MISMATCH_HOLD"
        remediation = "HOLD_FOR_CANONICAL_RECREATION"
        if not pr_matches_merged:
            reason = (
                f"PR manifest blob ({pr_blob}) differs from merged commit blob ({merged_blob}); "
                "cannot bind candidate provenance."
            )
        else:
            commit_summary = ", ".join(c["sha"][:8] for c in intervening_commits) or "unknown"
            reason = (
                f"Merged candidate PR manifest blob ({merged_blob}) differs from current main "
                f"manifest blob ({main_blob}) due to intervening main commit(s): {commit_summary}. "
                "Hold publication for this candidate PR and either recreate a canonical candidate "
                "bound to current main or publish via an explicit current-main re-qualification run."
            )

    report: dict[str, Any] = {
        "schemaVersion": "pgextwin-candidate-manifest-provenance-precheck/v1",
        "extension": extension,
        "status": status,
        "remediation": remediation,
        "prManifestBlob": pr_blob,
        "mergedManifestBlob": merged_blob,
        "currentMainManifestBlob": main_blob,
        "prMatchesMerged": pr_matches_merged,
        "mergedMatchesMain": merged_matches_main,
        "interveningCommits": intervening_commits,
        "reason": reason,
    }
    if tsl_check is not None:
        report["tslRejection"] = tsl_check
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Pre-verify candidate manifest Git blob provenance against main.")
    parser.add_argument("--repo", type=Path, default=ROOT)
    parser.add_argument("--extension", required=True)
    parser.add_argument("--merge-commit", required=True, help="Merged candidate commit SHA on main")
    parser.add_argument("--pr-blob", default=None, help="Optional PR head manifest blob SHA (defaults to merge-commit blob)")
    parser.add_argument("--main-ref", default="HEAD", help="Current main ref to compare against")
    parser.add_argument("--fail-on-mismatch", action="store_true")
    args = parser.parse_args(argv)

    merged_blob = resolve_manifest_blob(args.repo, args.merge_commit, args.extension)
    pr_blob = args.pr_blob or merged_blob
    main_blob = resolve_manifest_blob(args.repo, args.main_ref, args.extension)
    intervening = list_intervening_commits(args.repo, args.merge_commit, args.main_ref, args.extension)
    tsl_check = verify_timescaledb_tsl_rejection(args.repo) if args.extension == "timescaledb" else None

    report = evaluate_provenance(
        extension=args.extension,
        pr_blob=pr_blob,
        merged_blob=merged_blob,
        main_blob=main_blob,
        intervening_commits=intervening,
        tsl_check=tsl_check,
    )
    print(json.dumps(report, indent=2))
    if tsl_check is not None and not tsl_check["verified"]:
        return 2
    if args.fail_on_mismatch and report["status"] != "MATCH":
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
