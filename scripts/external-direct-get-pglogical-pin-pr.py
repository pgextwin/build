#!/usr/bin/env python3
"""Authentic signed pglogical 2.4.8-w1 four-asset metadata App PR; NO original ZIPs.

Only a dedicated, owner-approved same-Run Build job following independent
Sigstore verification may propose this immutable Catalog PR. Not publication.
"""
from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import importlib.util
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "existing_exact_public_pin_pr", ROOT / "scripts/external-direct-get-public-pin-pr.py")
old = importlib.util.module_from_spec(spec)
spec.loader.exec_module(old)

EXT = "pglogical"
SOURCE = "semihkiroglu/pglogical-windows"
REPO_ID = 1324318750
RELEASE_ID = 381578857
TAG = "2.4.8-w1"
PRODUCER_RUN_ID = "33683623757"
UPSTREAM_COPYRIGHT_URL = "https://github.com/2ndQuadrant/pglogical/blob/REL2_4_8/COPYRIGHT"
PRODUCER_LICENSE_URL = f"https://github.com/{SOURCE}/blob/{TAG}/LICENSE"
PRODUCER_NOTICES_URL = f"https://github.com/{SOURCE}/blob/{TAG}/THIRD_PARTY_NOTICES.md"
ASSETS = {
    "15": (541766450, 176749,
           "ff60107d6adef9a5b61dc2b78214f8ac9831a8df8f230a9cd9c90e7f7d3ebef2"),
    "16": (541766449, 176275,
           "be599b6d3171cbb4d12d26bab51f909cb179af3ad7b4b6768c5fb89f4dec1157"),
    "17": (541766446, 176170,
           "3cba8b233db52835ca62586d337132c816c42237151716e57dfa28a860633d7b"),
    "18": (541766448, 176460,
           "1f69a4528b506a1bda01b8171f83d44268bbefe08b0adab49e00788c26d52eb3"),
}


def require(condition, reason):
    old.require(condition, reason)


def verify_pglogical_manifest(doc, build_sha, catalog_sha, runid, now):
    require(type(doc) is dict and set(doc) == old.TOP_KEYS,
            "unknown pglogical cohort admission envelope")
    for key, value in (
        ("schemaVersion", "pgextwin-external-direct-get-admission/v1"),
        ("sourceKind", "EXTERNAL_GITHUB_RELEASE_ASSET"),
        ("issuerRepository", old.BUILD), ("issuerCommit", build_sha),
        ("catalogCommit", catalog_sha), ("issuerEvent", "workflow_dispatch"),
        ("issuerRunId", runid), ("issuerRunAttempt", 1),
        ("ownerActor", "ShutenOishi"), ("ownerId", 27071164),
        ("publisherEnvironment", old.ENVIRONMENT), ("publisherAppId", 5609317),
        ("approvedOperation", old.OPERATION), ("downloadAuthorized", True),
        ("mirrorAuthorized", False), ("redistributionAuthorized", False),
    ):
        require(type(doc[key]) is type(value) and doc[key] == value,
                "untrusted source/operation/owner identity: " + key)
    issued = old.parse_utc(doc["issuedAt"])
    expires = old.parse_utc(doc["expiresAt"])
    require(expires - issued == timedelta(hours=24)
            and issued <= now < expires, "invalid/expired pglogical cohort permission")
    rows = doc["records"]
    require(type(rows) is list and len(rows) == 4, "unknown pglogical signed cohort size")
    for expected_major, row in zip(("15", "16", "17", "18"), rows):
        require(type(row) is dict and set(row) == old.ROW_KEYS, "unreviewed signed row")
        aid, length, sha = ASSETS[expected_major]
        asset = f"pglogical-2.4.8-pg{expected_major}-w1-x64.zip"
        url = f"https://github.com/{SOURCE}/releases/download/{TAG}/{asset}"
        for key, expected in (
            ("sourceGroup", "external"), ("extension", EXT),
            ("pgMajor", expected_major), ("sourceRepo", SOURCE),
            ("repositoryId", REPO_ID), ("releaseTag", TAG),
            ("releaseId", RELEASE_ID), ("assetId", aid),
            ("assetName", asset), ("originalBytes", length),
            ("originalSha256", sha), ("originalProviderUrl", url),
            ("licenseUrl", PRODUCER_LICENSE_URL),
            ("approvedOperation", old.OPERATION),
            ("downloadAuthorized", True), ("mirrorAuthorized", False),
        ):
            require(type(row[key]) is type(expected) and row[key] == expected,
                    "changed signed exact asset or permission: " + key)
        require(type(row["targetEnvironment"]) is str
                and len(row["targetEnvironment"]) >= 60
                and ("PostgreSQL " + expected_major) in row["targetEnvironment"]
                and "Windows x64" in row["targetEnvironment"]
                and type(row["noticeTreatment"]) is str
                and len(row["noticeTreatment"]) >= 100
                and UPSTREAM_COPYRIGHT_URL in row["noticeTreatment"]
                and PRODUCER_NOTICES_URL in row["noticeTreatment"]
                and type(row["dependencyTreatment"]) is str
                and len(row["dependencyTreatment"]) >= 100
                and SOURCE in row["dependencyTreatment"]
                and PRODUCER_RUN_ID in row["dependencyTreatment"],
                "unreviewed ABI, producer provenance or user-visible notice/dependency")
    return expires


def path_for(runid, name):
    require(type(runid) is int and 0 < runid < 10**15
            and name in ("external-get-admission.json", "attestation.json"),
            "nonimmutable signed file path")
    return f"external/signed-direct-get/pglogical/run-{runid}/{name}"


def allowed_write(method, route, runid):
    allowed = {
        ("POST", "/repos/pgextwin/catalog/git/refs"),
        ("POST", "/repos/pgextwin/catalog/pulls"),
    } | {
        ("PUT", "/repos/pgextwin/catalog/contents/" + path_for(runid, f))
        for f in ("external-get-admission.json", "attestation.json")
    }
    require((method, route) in allowed, "Catalog PR-only App write allowlist")


def make_pr(api, token, runid, catalog_sha, contents, expiry):
    base = "/repos/pgextwin/catalog"
    branch_name = f"issue112-pglogical-signed-get-run-{runid}"
    current = api("GET", base + "/branches/main", token)
    require(current.get("protected") is True
            and current.get("commit", {}).get("sha") == catalog_sha,
            "protected Catalog advanced before proposal")
    allowed_write("POST", base + "/git/refs", runid)
    api("POST", base + "/git/refs", token, {
        "ref": "refs/heads/" + branch_name, "sha": catalog_sha})
    for name in ("external-get-admission.json", "attestation.json"):
        dest = path_for(runid, name)
        route = base + "/contents/" + dest
        raw = contents[name]
        allowed_write("PUT", route, runid)
        api("PUT", route, token, {
            "message": "chore(#112): create-only genuine four-PG pglogical GET permission " + name,
            "branch": branch_name,
            "content": base64.b64encode(raw).decode("ascii"),
        })
        fetched = api("GET", route + "?ref=" + branch_name, token)
        require(fetched.get("type") == "file"
                and fetched.get("path") == dest
                and base64.b64decode(fetched.get("content", "")) == raw,
                "same bytes not read back on protected PR branch")
    current = api("GET", base + "/branches/main", token)
    require(current.get("protected") is True
            and current.get("commit", {}).get("sha") == catalog_sha
            and datetime.now(timezone.utc) < expiry,
            "Catalog moved or signed cohort permission already expired")
    allowed_write("POST", base + "/pulls", runid)
    pr = api("POST", base + "/pulls", token, {
        "title": f"feat(#112): genuine signed four-PG pglogical 2.4.8-w1 original GET-only Run {runid}",
        "head": branch_name, "base": "main", "draft": False,
        "body": (
            "True owner workflow_dispatch protected Build/main, reviewed Publisher "
            "Environment, same-Run independent Sigstore verification, live producer "
            "Sigstore SLSA Provenance v1 verification (semihkiroglu/pglogical-windows "
            "Run 33683623757), and exact original PG15-18 bytes. Metadata only; zero "
            "third-party ZIPs. 24-hour expiry; MIRROR_DENY and REDISTRIBUTION_DENY. "
            "No public permission until protected merge plus original postmerge and "
            "actual public CLI GET E2E. Companion upstream COPYRIGHT and producer "
            "THIRD_PARTY_NOTICES.md links preserved. Issue pgextwin/build#112."
        ),
    })
    require(type(pr.get("number")) is int and pr["number"] > 0
            and pr.get("head", {}).get("ref") == branch_name
            and pr.get("base", {}).get("ref") == "main",
            "genuine App Catalog PR proposal did not materialize")
    return pr["number"]


def main():
    try:
        env = dict(os.environ)
        event = json.loads(Path(env["GITHUB_EVENT_PATH"]).read_bytes(),
                           object_pairs_hook=old.no_duplicates)
        base = "repos/pgextwin/build/actions/runs/" + env["GITHUB_RUN_ID"]
        build_sha, catalog_sha, runid = old.check_run_context(
            env, event,
            branch=old.gh_read("repos/pgextwin/build/branches/main"),
            run=old.gh_read(base),
            jobs=old.gh_read(base + "/jobs?per_page=100"),
            approvals=old.gh_read(base + "/approvals"),
            catalog=old.gh_read("repos/pgextwin/catalog/branches/main"),
            expected_extension=EXT)
        files = old.read_exact(env["SIGNED_METADATA_DIR"])
        doc = json.loads(files["external-get-admission.json"],
                         object_pairs_hook=old.no_duplicates)
        expiry = verify_pglogical_manifest(doc, build_sha, catalog_sha, runid,
                                           datetime.now(timezone.utc))
        old.verify_sigstore(env["SIGNED_METADATA_DIR"], build_sha)
        api, jwt = old.load_app_primitives()
        key = env.pop("EXTERNAL_DIRECT_PROVIDER_APP_PRIVATE_KEY")
        with old.scoped_catalog_token(api, jwt, key) as token:
            number = make_pr(api, token, runid, catalog_sha, files, expiry)
        print(f"PGLOGICAL_FOUR_PG_SIGNED_METADATA_PROTECTED_PR={number} "
              "ZIP=NONE RELEASE=NONE APP_TOKEN_REVOKED=TRUE")
    except Exception:
        print("PGLOGICAL_SIGNED_PR_DENY; no App credentials, raw source or exception disclosed",
              file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
