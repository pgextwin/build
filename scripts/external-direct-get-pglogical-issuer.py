#!/usr/bin/env python3
"""Issue #112: exact four-asset pglogical 2.4.8-w1 GET-only manifest for owner Run.

Verifies exact original provider ZIP bytes, safe ZIP/PE structure, packaged
COPYRIGHT, AND live producer Sigstore SLSA Provenance v1 attestations before
emitting an unsigned short-lived manifest for Actions OIDC attestation.

This unsigned manifest is not approval: only the real protected Build/main
owner workflow_dispatch + Environment reviewer + same-Run OIDC Sigstore signer
can produce a transferable permission. No mirror, binary upload or Release.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
old_spec = importlib.util.spec_from_file_location(
    "issue112_original_issuer", ROOT / "scripts/external-direct-get-issuer.py")
old = importlib.util.module_from_spec(old_spec)
old_spec.loader.exec_module(old)

SOURCE = "semihkiroglu/pglogical-windows"
VERSION = "2.4.8"
TAG = "2.4.8-w1"
TAG_COMMIT = "98f8f67e5c3b963cbd93ef452ecf456d880bbfc4"
UPSTREAM_COMMIT = "9a0e182745885ad0152ea387988c95a483396a81"
PRODUCER_RUN_ID = "33683623757"
PRODUCER_SIGNER = SOURCE + "/.github/workflows/release.yml"
PRODUCER_PREDICATE = "https://slsa.dev/provenance/v1"
REPO_ID = 1324318750
RELEASE_ID = 381578857
RUNTIME_RUN_ID = 43443993355
RUNTIME_HEAD = "be04287af8da83c990446e1f8950d836a197ddb9"
INTAKE = "config/issue112-pglogical-248-direct-get-intake-v1.json"
UPSTREAM_COPYRIGHT_URL = "https://github.com/2ndQuadrant/pglogical/blob/REL2_4_8/COPYRIGHT"
PRODUCER_LICENSE_URL = f"https://github.com/{SOURCE}/blob/{TAG}/LICENSE"
PRODUCER_NOTICES_URL = f"https://github.com/{SOURCE}/blob/{TAG}/THIRD_PARTY_NOTICES.md"
PINS = {
    "15": (541766450, 176749,
           "ff60107d6adef9a5b61dc2b78214f8ac9831a8df8f230a9cd9c90e7f7d3ebef2"),
    "16": (541766449, 176275,
           "be599b6d3171cbb4d12d26bab51f909cb179af3ad7b4b6768c5fb89f4dec1157"),
    "17": (541766446, 176170,
           "3cba8b233db52835ca62586d337132c816c42237151716e57dfa28a860633d7b"),
    "18": (541766448, 176460,
           "1f69a4528b506a1bda01b8171f83d44268bbefe08b0adab49e00788c26d52eb3"),
}
RUNTIME_TWO_NODE_JOBS = {
    "15": "two-node-replication (15, 15.19.0)",
    "16": "two-node-replication (16, 16.15.5)",
    "17": "two-node-replication (17, 17.11.4)",
    "18": "two-node-replication (18, 18.6.5)",
}


def require(condition, why):
    old.require(condition, why)


def verify_original_zip(path, pg, inspect_zip_fn):
    """Independently hash exact provider ZIP, validate PE/ZIP layout and COPYRIGHT."""
    p = Path(path)
    aid, size, sha = PINS[pg]
    require(p.is_file() and not p.is_symlink() and p.stat().st_size == size,
            f"pglogical PG{pg} original ZIP absent or size mismatch")
    raw = p.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == sha,
            f"pglogical PG{pg} original byte SHA256 drift")
    payload = inspect_zip_fn(raw, int(pg))
    copyright_bytes = payload.get("share/pglogical/COPYRIGHT", b"")
    require(b"PostgreSQL Database Management System" in copyright_bytes
            and b"Permission to use, copy, modify, and distribute this software"
                in copyright_bytes,
            f"pglogical PG{pg} packaged COPYRIGHT missing expected PostgreSQL License text")
    return {
        "assetId": aid,
        "bytes": len(raw),
        "sha256": sha,
        "zipCrc": "PASS",
        "peMachine": "AMD64",
        "zipMembers": len(payload),
    }


def verify_producer_sigstore(zip_path, asset_name, expected_sha, *,
                             verified_statement_fn, runner=subprocess.run):
    """Cryptographically verify producer Sigstore SLSA Provenance v1 for exact ZIP."""
    command = [
        "gh", "attestation", "verify", str(zip_path),
        "--repo", SOURCE,
        "--signer-workflow", PRODUCER_SIGNER,
        "--source-digest", TAG_COMMIT,
        "--source-ref", "refs/heads/main",
        "--predicate-type", PRODUCER_PREDICATE,
        "--deny-self-hosted-runners",
        "--format", "json",
    ]
    result = runner(command, capture_output=True, text=True, timeout=180, check=False)
    require(result.returncode == 0 and 2 <= len(result.stdout) <= 4_000_000,
            "producer Sigstore SLSA Provenance verification failed for " + asset_name)
    try:
        proof = json.loads(result.stdout, object_pairs_hook=old.no_duplicates)
    except (ValueError, UnicodeError):
        raise old.Denied("external original GET-only issuer DENY: malformed producer Sigstore JSON") from None
    try:
        verified_statement_fn(proof, asset_name, expected_sha)
    except ValueError as exc:
        raise old.Denied("external original GET-only issuer DENY: " + str(exc)) from None
    return {"signerWorkflow": PRODUCER_SIGNER, "providerRunId": PRODUCER_RUN_ID}


def validate_source(catalog_checkout, catalog_branch, repo, tag_ref, release,
                    runtime, jobs, *, sigstore_runner=subprocess.run):
    root = Path(catalog_checkout)
    commit = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "HEAD"], capture_output=True, check=True,
        timeout=30).stdout.decode().strip()
    require(catalog_branch.get("protected") is True
            and catalog_branch.get("commit", {}).get("sha") == commit
            and old.SHA40.fullmatch(commit), "Catalog protected checkout drift")
    sys.path.insert(0, str(root / "scripts"))
    from external_direct_get_intake import validate_intake
    from external_direct_link_review import strict_read
    from issue112_pglogical_original_windows import inspect_zip
    from issue112_pglogical_vendor_sigstore import verified_statement

    doc = strict_read(root / INTAKE)
    rows = validate_intake(doc)
    require(len(rows) == 4
            and [r["pgMajor"] for r in rows] == ["15", "16", "17", "18"],
            "unexpected reviewed pglogical cohort length/PG selection")
    require(repo.get("id") == REPO_ID and repo.get("full_name") == SOURCE
            and repo.get("html_url") == "https://github.com/" + SOURCE
            and (tag_ref.get("object") or {}).get("type") == "commit"
            and (tag_ref.get("object") or {}).get("sha") == TAG_COMMIT
            and release.get("id") == RELEASE_ID
            and release.get("tag_name") == TAG
            and release.get("html_url") == f"https://github.com/{SOURCE}/releases/tag/{TAG}"
            and release.get("draft") is False and release.get("prerelease") is False,
            "untrusted pglogical provider Release or tag identity")
    assets = release.get("assets")
    require(type(assets) is list and 1 <= len(assets) <= 100,
            "unexpected provider asset inventory")

    seen = set()
    originals = []
    batch_dir = Path(os.environ["ORIGINAL_PGLOGICAL_DIR"])
    for row in rows:
        pg = row["pgMajor"]
        aid, size, sha = PINS[pg]
        filename = f"pglogical-{VERSION}-pg{pg}-w1-x64.zip"
        url = f"https://github.com/{SOURCE}/releases/download/{TAG}/{filename}"
        require(row["extension"] == "pglogical"
                and row["providerType"] == "community"
                and row["upstreamVersion"] == VERSION
                and row["sourceRepo"] == SOURCE
                and row["repositoryId"] == REPO_ID
                and row["releaseId"] == RELEASE_ID
                and row["releaseTag"] == TAG
                and row["assetId"] == aid
                and row["assetName"] == filename
                and row["originalBytes"] == size
                and row["originalSha256"] == sha
                and row["originalProviderUrl"] == url
                and row["licenseSpdx"] == "PostgreSQL"
                and row["licenseUrl"] == PRODUCER_LICENSE_URL
                and UPSTREAM_COPYRIGHT_URL in row["noticeTreatment"]
                and PRODUCER_NOTICES_URL in row["noticeTreatment"]
                and SOURCE in row["dependencyTreatment"]
                and PRODUCER_RUN_ID in row["dependencyTreatment"]
                and row["sourcePublisherAuthorized"] is False
                and row["downloadAuthorized"] is False
                and row["mirrorAuthorized"] is False
                and row["runtimeEvidence"]["repository"] == "pgextwin/catalog"
                and row["runtimeEvidence"]["runId"] == RUNTIME_RUN_ID
                and row["runtimeEvidence"]["event"] == "pull_request"
                and row["runtimeEvidence"]["headSha"] == RUNTIME_HEAD,
                "unreviewed pglogical source row or privilege mismatch")
        matching = [a for a in assets if a.get("id") == aid or a.get("name") == filename]
        require(len(matching) == 1
                and matching[0].get("id") == aid and matching[0].get("name") == filename
                and matching[0].get("size") == size
                and matching[0].get("browser_download_url") == url
                and matching[0].get("state") == "uploaded"
                and matching[0].get("digest") == "sha256:" + sha,
                "provider metadata identity/digest mismatch")
        require(aid not in seen, "replayed asset across signed cohort")
        seen.add(aid)

        original = batch_dir / filename
        evidence = verify_original_zip(original, pg, inspect_zip)
        sigstore_proof = verify_producer_sigstore(
            original, filename, sha,
            verified_statement_fn=verified_statement,
            runner=sigstore_runner,
        )
        evidence["producerSigstore"] = sigstore_proof
        originals.append((row, evidence))

    require(runtime.get("id") == RUNTIME_RUN_ID
            and runtime.get("event") == "pull_request"
            and runtime.get("run_attempt") == 1
            and runtime.get("status") == "completed"
            and runtime.get("conclusion") == "success"
            and runtime.get("head_sha") == RUNTIME_HEAD
            and runtime.get("path") == ".github/workflows/issue112-pglogical-two-node-e2e.yml"
            and (runtime.get("repository") or {}).get("full_name") == "pgextwin/catalog",
            "not authentic pglogical two-node Windows qualification run")
    named = {j.get("name"): j for j in jobs.get("jobs", [])}
    required_jobs = (
        ["hostile-offline-sigstore"]
        + [RUNTIME_TWO_NODE_JOBS[pg] for pg in PINS]
        + [f"independent-provider-sigstore ({pg})" for pg in PINS]
    )
    require(all(named.get(job_name, {}).get("conclusion") == "success"
                and named[job_name].get("run_id") == RUNTIME_RUN_ID
                for job_name in required_jobs),
            "one or more pglogical Windows two-node or Sigstore qualification jobs not successful")
    return commit, originals


def manifest(build_sha, runid, catalog_sha, verified, now):
    n = now.astimezone(timezone.utc).replace(microsecond=0)
    require(old.SHA40.fullmatch(build_sha) and old.SHA40.fullmatch(catalog_sha)
            and len(verified) == 4 and type(runid) is int and runid > 0,
            "invalid signed subject source or pglogical cohort")
    return {
        "schemaVersion": "pgextwin-external-direct-get-admission/v1",
        "sourceKind": "EXTERNAL_GITHUB_RELEASE_ASSET",
        "issuerRepository": old.BUILD, "issuerCommit": build_sha,
        "catalogCommit": catalog_sha, "issuerEvent": "workflow_dispatch",
        "issuerRunId": runid, "issuerRunAttempt": 1,
        "ownerActor": old.OWNER, "ownerId": old.OWNER_ID,
        "publisherEnvironment": "external-direct-provider-publisher",
        "publisherAppId": old.APP_ID,
        "approvedOperation": old.OPERATION,
        "issuedAt": n.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "expiresAt": (n + timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "downloadAuthorized": True, "mirrorAuthorized": False,
        "redistributionAuthorized": False,
        "records": [{
            "sourceGroup": "external", "extension": "pglogical",
            "pgMajor": row["pgMajor"],
            "targetEnvironment": row["targetEnvironment"],
            "sourceRepo": SOURCE, "repositoryId": REPO_ID,
            "releaseTag": TAG, "releaseId": RELEASE_ID,
            "assetName": row["assetName"], "assetId": row["assetId"],
            "originalBytes": row["originalBytes"],
            "originalSha256": row["originalSha256"],
            "originalProviderUrl": row["originalProviderUrl"],
            "licenseUrl": row["licenseUrl"],
            "noticeTreatment": row["noticeTreatment"],
            "dependencyTreatment": row["dependencyTreatment"],
            "approvedOperation": old.OPERATION,
            "downloadAuthorized": True, "mirrorAuthorized": False,
        } for row, _ in verified],
    }


def main():
    stage = "OWNER_RUN"
    try:
        env = dict(os.environ)
        event = json.loads(Path(env["GITHUB_EVENT_PATH"]).read_bytes(),
                           object_pairs_hook=old.no_duplicates)
        build, runid = old.validate_original_owner_run(
            env, event,
            old.gh_get("repos/pgextwin/build/branches/main"),
            old.gh_get("repos/pgextwin/build/actions/runs/" + env["GITHUB_RUN_ID"]),
            expected_extension="pglogical")
        stage = "CATALOG_PROVIDER_ORIGINAL"
        catalog = Path(env["CATALOG_CHECKOUT"])
        sha, verified = validate_source(
            catalog,
            old.gh_get("repos/pgextwin/catalog/branches/main"),
            old.gh_get("repos/" + SOURCE),
            old.gh_get(f"repos/{SOURCE}/git/ref/tags/{TAG}"),
            old.gh_get(f"repos/{SOURCE}/releases/tags/{TAG}"),
            old.gh_get(f"repos/pgextwin/catalog/actions/runs/{RUNTIME_RUN_ID}"),
            old.gh_get(f"repos/pgextwin/catalog/actions/runs/{RUNTIME_RUN_ID}/jobs?per_page=100"))
        stage = "APP_SCOPE"
        api, jwt = old.load_external_app_helpers()
        old.verify_app_readonly(env["EXTERNAL_DIRECT_PROVIDER_APP_PRIVATE_KEY"], api=api, jwt=jwt)
        stage = "SOURCE_RECHECK"
        require(old.gh_get("repos/pgextwin/build/branches/main")["commit"]["sha"] == build
                and old.gh_get("repos/pgextwin/catalog/branches/main")["commit"]["sha"] == sha,
                "protected source changed during issuance")
        stage = "MANIFEST"
        result = manifest(build, runid, sha, verified, datetime.now(timezone.utc))
        stage = "OUTPUT_CREATE"
        p = Path(env["OUTPUT_FILE"])
        require(not p.exists() and not p.is_symlink(), "non-create-only signed subject")
        with p.open("xb") as f:
            f.write((json.dumps(result, sort_keys=True, separators=(",", ":"),
                                ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8"))
        print("PGLOGICAL_FOUR_ASSET_SIGNABLE_SUBJECT_ONLY; "
              "PRODUCER_SIGSTORE_SLSA=PASS SIGNATURE=NEXT_GENUINE_OIDC_STEP "
              "ZIP_UPLOAD=NONE MIRROR=DENY")
    except Exception as error:
        print(old.denial_diagnostic(stage, error), file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
