#!/usr/bin/env python3
"""Unit tests for PR-B8 (F21-12 / R4-06 / CB-70): Step 6 route separation and central postmerge audit.

Covers TC-01..TC-24 and mandatory negatives NP8-01..NP8-30.
"""
from __future__ import annotations

import base64
from copy import deepcopy
from datetime import date
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT / "scripts"
TESTS_DIR = ROOT / "tests"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))


def _load(module_name: str, path: Path):
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


audit = _load("central_postmerge_audit", SCRIPTS_DIR / "central-postmerge-audit.py")
route = _load("central_postmerge_route", SCRIPTS_DIR / "central-postmerge-route.py")
live = _load("central_postmerge_audit_live", SCRIPTS_DIR / "central-postmerge-audit-live.py")
local_auth_central = _load("local_auth_central", SCRIPTS_DIR / "local_auth_central.py")
fleet_origin = _load("fleet_candidate_origin", SCRIPTS_DIR / "fleet_candidate_origin.py")
legacy_intent_test = _load("legacy_intent_test", TESTS_DIR / "test-automatic-signed-build-intent-output.py")
security_test = _load("security_test", TESTS_DIR / "test-github-actions-security.py")

BEFORE_SHA = "7ad169db874aa66364183352f6ba2805a8e64474"
AFTER_SHA = "1111111111111111111111111111111111111111"
HEAD_SHA = "2222222222222222222222222222222222222222"
UPSTREAM_COMMIT = "4444444444444444444444444444444444444444"
UPSTREAM_COMMIT_16 = "5555555555555555555555555555555555555555"
CANDIDATE_ID = "0123456789abcdef0123"
PR_NUMBER = 730
AUDIT_RUN_ID = 46200000100
ORIGIN_RUN_ID = 46199900000
DECISION_ARTIFACT_ID = 990000111
ORIGIN_ARTIFACT_ID = 990000222
APP_CFG = fleet_origin.APP

FLEET_META = json.loads((ROOT / "metadata" / "automation-fleet.json").read_text(encoding="utf-8"))
PG_META = json.loads((ROOT / "metadata" / "postgresql.json").read_text(encoding="utf-8"))
ADMISSION_META = json.loads((ROOT / "metadata" / "postgresql-admission.json").read_text(encoding="utf-8"))
LOCAL_AUTH_META = json.loads((ROOT / "metadata" / "local-candidate-authority.json").read_text(encoding="utf-8"))


def _git_blob_sha(raw: bytes) -> str:
    return hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()


def _contents_payload(path: str, obj: dict | bytes) -> dict:
    raw = obj if isinstance(obj, (bytes, bytearray)) else (json.dumps(obj, indent=2) + "\n").encode("utf-8")
    return {
        "path": path,
        "encoding": "base64",
        "sha": _git_blob_sha(raw),
        "size": len(raw),
        "content": base64.b64encode(raw).decode("ascii"),
    }


def _single_upstream_manifest(name: str = "pg_permissions") -> dict:
    return {
        "schemaVersion": 1,
        "name": name,
        "upstream": {
            "repository": "cybertec-postgresql/pg_permissions",
            "ref": "REL_1_7",
            "version": "1.7",
            "commit": UPSTREAM_COMMIT,
        },
        "postgresql": {"majors": [14, 15, 16, 17, 18, 19]},
        "windows": {"architecture": "x64"},
        "build": {"distribution": "dll-sql"},
        "packaging": {
            "files": [
                {
                    "source": "buildOutput",
                    "path": "pg_permissions.dll",
                    "destination": "lib/pg_permissions.dll",
                    "targets": ["install", "zip"],
                }
            ],
            "packageInfo": ["pg_permissions 1.7"],
        },
        "license": {
            "verifyAgainstUpstream": True,
            "upstreamPath": "LICENSE",
        },
        "watch": {
            "source": "github",
            "strategy": "github-releases",
            "prereleases": False,
            "stableTagPattern": "^REL_[0-9]+_[0-9]+$",
        },
    }


def _per_pg_manifest(name: str = "pgaudit") -> dict:
    majors = [14, 15, 16, 17, 18, 19]
    per_pg_up = {
        str(m): {
            "ref": f"{m}.0",
            "version": f"{m}.0",
            "commit": UPSTREAM_COMMIT if m != 16 else UPSTREAM_COMMIT_16,
        }
        for m in majors
    }
    per_pg_watch = {str(m): {"tagPattern": f"^{m}\\.[0-9]+$"} for m in majors}
    return {
        "schemaVersion": 1,
        "name": name,
        "upstream": {
            "repository": "pgaudit/pgaudit",
            "perPostgresql": per_pg_up,
        },
        "postgresql": {"majors": majors},
        "windows": {"architecture": "x64"},
        "build": {"distribution": "dll-sql"},
        "packaging": {
            "files": [
                {
                    "source": "buildOutput",
                    "path": "pgaudit.dll",
                    "destination": "lib/pgaudit.dll",
                    "targets": ["install", "zip"],
                }
            ],
            "packageInfo": ["pgaudit"],
        },
        "license": {
            "verifyAgainstUpstream": True,
            "upstreamPath": "LICENSE",
        },
        "watch": {
            "source": "github",
            "strategy": "github-releases-per-postgresql",
            "prereleases": False,
            "perPostgresql": per_pg_watch,
        },
    }


def _build_fixture(
    *,
    extension: str = "pg_permissions",
    manifest: dict | None = None,
    today: date = date(2026, 11, 29),
    selective_conclusion: str = "success",
) -> dict:
    manifest = _single_upstream_manifest(extension) if manifest is None else manifest
    manifest_path = f"extensions/{extension}/extension.json"
    manifest_source = _contents_payload(manifest_path, manifest)
    blob_sha = manifest_source["sha"]
    branch_name = f"auto-candidate/{extension}/{CANDIDATE_ID}"

    origin_record = {
        "schemaVersion": 1,
        "repository": "pgextwin/build",
        "repositoryId": APP_CFG["buildRepositoryId"],
        "appId": APP_CFG["appId"],
        "botUserId": APP_CFG["botUserId"],
        "baseSha": BEFORE_SHA,
        "headSha": HEAD_SHA,
        "manifestBlob": blob_sha,
        "runId": ORIGIN_RUN_ID,
        "runAttempt": 1,
        "runSha": BEFORE_SHA,
        "decisionArtifactId": DECISION_ARTIFACT_ID,
        "decision": {
            "schemaVersion": 1,
            "status": "candidate",
            "releasePolicy": "manual-only",
            "extension": extension,
            "repository": manifest["upstream"]["repository"],
            "candidateId": CANDIDATE_ID,
            "branch": branch_name,
            "firstRelease": False,
        },
    }
    pr_body = (
        f"Automated central candidate update for {extension}.\n"
        f"<!-- pgextwin-candidate:v1:{CANDIDATE_ID} -->\n"
        f"{fleet_origin.marker(origin_record)}\n"
    )
    origin_artifact_name = (
        "candidate-origin-build-"
        + hashlib.sha256(fleet_origin.proof_bytes(origin_record, PR_NUMBER)).hexdigest()
    )

    event = {
        "ref": "refs/heads/main",
        "before": BEFORE_SHA,
        "after": AFTER_SHA,
        "created": False,
        "deleted": False,
        "repository": {"id": APP_CFG["buildRepositoryId"], "full_name": "pgextwin/build"},
        "sender": {"login": "ShutenOishi"},
        "commits": [{"id": AFTER_SHA}],
    }
    branch = {
        "name": "main",
        "protected": True,
        "commit": {"sha": AFTER_SHA},
        "protection": {
            "required_status_checks": {
                "checks": [{"context": "resolver", "app_id": 15368}],
            }
        },
    }
    file_entry = {"filename": manifest_path, "status": "modified", "sha": blob_sha}
    commit = {
        "sha": AFTER_SHA,
        "parents": [{"sha": BEFORE_SHA}, {"sha": HEAD_SHA}],
        "files": [deepcopy(file_entry)],
    }
    head_commit = {
        "sha": HEAD_SHA,
        "parents": [{"sha": BEFORE_SHA}],
        "files": [deepcopy(file_entry)],
    }
    pr = {
        "number": PR_NUMBER,
        "state": "closed",
        "merged": True,
        "draft": False,
        "merge_commit_sha": AFTER_SHA,
        "merged_by": {"login": "ShutenOishi"},
        "user": {
            "login": APP_CFG["slug"] + "[bot]",
            "type": "Bot",
            "id": APP_CFG["botUserId"],
        },
        "performed_via_github_app": {"id": APP_CFG["appId"]},
        "base": {
            "ref": "main",
            "sha": BEFORE_SHA,
            "repo": {"id": APP_CFG["buildRepositoryId"], "full_name": "pgextwin/build"},
        },
        "head": {
            "ref": branch_name,
            "sha": HEAD_SHA,
            "repo": {"id": APP_CFG["buildRepositoryId"], "full_name": "pgextwin/build"},
        },
        "body": pr_body,
    }
    linked_pulls = [{"number": PR_NUMBER}]
    pr_files = [deepcopy(file_entry)]

    check_runs_list = [
        {
            "id": 14110000001,
            "name": "resolver",
            "status": "completed",
            "conclusion": "success",
            "app": {"id": 15368},
            "check_suite": {"id": 12490000001},
        }
    ]
    if selective_conclusion is not None:
        check_runs_list.append(
            {
                "id": 14110000002,
                "name": f"Selective extension CI ({extension})",
                "status": "completed",
                "conclusion": selective_conclusion,
                "app": {"id": 15368},
                "check_suite": {"id": 12490000001},
            }
        )
    head_check_runs = {"total_count": len(check_runs_list), "check_runs": check_runs_list}
    head_workflow_runs = {
        "total_count": 1,
        "workflow_runs": [
            {
                "id": 46199999000,
                "path": ".github/workflows/validate.yml",
                "event": "pull_request",
                "head_sha": HEAD_SHA,
                "status": "completed",
                "conclusion": "success",
                "check_suite_id": 12490000001,
            }
        ],
    }
    origin_app = {
        "id": APP_CFG["appId"],
        "slug": APP_CFG["slug"],
        "owner": {"login": "pgextwin"},
    }
    origin_run = {
        "id": ORIGIN_RUN_ID,
        "event": "schedule",
        "path": ".github/workflows/fleet-upstream-watch.yml",
        "head_branch": "main",
        "head_sha": BEFORE_SHA,
        "run_attempt": 1,
        "status": "completed",
        "conclusion": "success",
        "repository": {"id": APP_CFG["buildRepositoryId"], "full_name": "pgextwin/build"},
        "head_repository": {"id": APP_CFG["buildRepositoryId"], "full_name": "pgextwin/build"},
    }
    origin_jobs = {
        "total_count": 2,
        "jobs": [
            {
                "name": "readonly-fleet",
                "run_id": ORIGIN_RUN_ID,
                "run_attempt": 1,
                "head_sha": BEFORE_SHA,
                "status": "completed",
                "conclusion": "success",
                "steps": [],
            },
            {
                "name": f"fleet-candidate / Bind fleet candidate {extension}",
                "run_id": ORIGIN_RUN_ID,
                "run_attempt": 1,
                "head_sha": BEFORE_SHA,
                "status": "completed",
                "conclusion": "success",
                "steps": [
                    {
                        "name": "Preserve exact App candidate origin",
                        "status": "completed",
                        "conclusion": "success",
                    }
                ],
            },
        ],
    }
    wf_ref = {
        "id": ORIGIN_RUN_ID,
        "repository_id": APP_CFG["buildRepositoryId"],
        "head_repository_id": APP_CFG["buildRepositoryId"],
        "head_branch": "main",
        "head_sha": BEFORE_SHA,
    }
    origin_artifacts = {
        "total_count": 2,
        "artifacts": [
            {
                "id": DECISION_ARTIFACT_ID,
                "name": f"candidate-decision-{extension}",
                "expired": False,
                "digest": "sha256:" + "a" * 64,
                "size_in_bytes": 512,
                "workflow_run": deepcopy(wf_ref),
            },
            {
                "id": ORIGIN_ARTIFACT_ID,
                "name": origin_artifact_name,
                "expired": False,
                "digest": "sha256:" + "b" * 64,
                "size_in_bytes": 512,
                "workflow_run": deepcopy(wf_ref),
            },
        ],
    }
    return {
        "repository": "pgextwin/build",
        "event_name": "push",
        "ref": "refs/heads/main",
        "github_sha": AFTER_SHA,
        "audit_run_id": AUDIT_RUN_ID,
        "run_attempt": 1,
        "event": event,
        "branch": branch,
        "commit": commit,
        "linked_pulls": linked_pulls,
        "pr": pr,
        "pr_files": pr_files,
        "head_commit": head_commit,
        "manifest_source": manifest_source,
        "fleet_metadata": deepcopy(FLEET_META),
        "postgresql_metadata": deepcopy(PG_META),
        "admission_metadata": deepcopy(ADMISSION_META),
        "head_check_runs": head_check_runs,
        "head_workflow_runs": head_workflow_runs,
        "origin_run": origin_run,
        "origin_jobs": origin_jobs,
        "origin_artifacts": origin_artifacts,
        "origin_app": origin_app,
        "origin_run_compare": None,
        "local_auth_policy": deepcopy(LOCAL_AUTH_META),
        "expected_extension": extension,
        "expected_candidate_branch": branch_name,
        "expected_candidate_pr": str(PR_NUMBER),
        "expected_merge_sha": AFTER_SHA,
        "reusable_workflow_sha": AFTER_SHA,
        "today": today,
    }


def _normal_pr_fixture(*, launch_targets=None):
    launch_targets = ["pg_permissions"] if launch_targets is None else launch_targets
    pr = {
        "number": 725,
        "state": "closed",
        "merged": True,
        "draft": False,
        "merge_commit_sha": AFTER_SHA,
        "user": {"login": "ShutenOishi", "type": "User", "id": 12345},
        "head": {"ref": "f2-2/migrate-pg-permissions", "sha": HEAD_SHA},
        "base": {"ref": "main", "sha": BEFORE_SHA},
        "body": "Migrate pg_permissions into extensions/pg_permissions/",
    }
    commit = {
        "sha": AFTER_SHA,
        "parents": [{"sha": BEFORE_SHA}, {"sha": HEAD_SHA}],
        "files": [
            {"filename": "extensions/pg_permissions/extension.json", "status": "added", "sha": "a" * 40},
            {"filename": "extensions/pg_permissions/adapter.ps1", "status": "added", "sha": "b" * 40},
        ],
    }
    branch = {
        "name": "main",
        "protected": True,
        "commit": {"sha": AFTER_SHA},
        "protection": {"required_status_checks": {"checks": [{"context": "resolver", "app_id": 15368}]}},
    }
    runs = [
        {
            "id": 2001,
            "name": "resolver",
            "status": "completed",
            "conclusion": "success",
            "app": {"id": 15368},
            "check_suite": {"id": 3001},
        }
    ]
    for idx, ext in enumerate(launch_targets, start=2):
        runs.append(
            {
                "id": 2000 + idx,
                "name": f"Selective extension CI ({ext})",
                "status": "completed",
                "conclusion": "success",
                "app": {"id": 15368},
                "check_suite": {"id": 3001},
            }
        )
    router_result = {
        "resolver_conclusion": "success",
        "pending": 0,
        "targets": list(launch_targets),
        "launch_targets": list(launch_targets),
    }
    return {
        "repository": "pgextwin/build",
        "merge_sha": AFTER_SHA,
        "pr": pr,
        "commit": commit,
        "branch": branch,
        "check_runs": {"total_count": len(runs), "check_runs": runs},
        "router_result": router_result,
    }


class TestCentralPostmergeAudit(unittest.TestCase):
    def assertAuditError(self, expected_code, fn, *args, **kwargs):
        with self.assertRaises(audit.CentralPostmergeAuditError) as ctx:
            fn(*args, **kwargs)
        self.assertEqual(ctx.exception.code, expected_code, str(ctx.exception))

    # TC-01: Normal migration PR classified as normal_migration_or_other_pr, exit 0
    def test_tc01_classify_normal_migration_pr(self):
        nf = _normal_pr_fixture()
        res = route.classify_push(
            repository="pgextwin/build",
            before=BEFORE_SHA,
            after=AFTER_SHA,
            commit=nf["commit"],
            linked_pulls=[{"number": nf["pr"]["number"]}],
            pr=nf["pr"],
            pr_files=nf["commit"]["files"],
        )
        self.assertEqual(res["route"], "normal_migration_or_other_pr")
        self.assertFalse(res["is_central_candidate"])

    # TC-02: Normal migration PR Step 6 verification (--merge 2-parent, resolver, selective CI, non-dependent)
    def test_tc02_verify_normal_migration_pr(self):
        nf = _normal_pr_fixture(launch_targets=["pg_permissions"])
        out = route.verify_normal_migration_pr(**nf, expected_extensions=["pg_permissions"])
        self.assertEqual(out["route"], "normal_migration_pr")
        self.assertEqual(out["mainMergeSha"], AFTER_SHA)
        self.assertEqual(out["mainParentBeforeSha"], BEFORE_SHA)
        self.assertEqual(out["prHeadSha"], HEAD_SHA)
        self.assertFalse(out["dependsOnPostmergeReusable"])
        self.assertEqual(out["launchTargets"], ["pg_permissions"])

    # TC-03: Normal infrastructure PR with empty launch_targets
    def test_tc03_verify_normal_infra_pr_empty_launch_targets(self):
        nf = _normal_pr_fixture(launch_targets=[])
        out = route.verify_normal_migration_pr(**nf)
        self.assertEqual(out["launchTargets"], [])
        self.assertFalse(out["dependsOnPostmergeReusable"])

    # TC-03b: Matrix-expanded selective CI reports leaf check runs
    # ("<caller> / <job>") instead of one caller-level check run.
    def _leaf_fixture(self):
        nf = _normal_pr_fixture(launch_targets=["pg_permissions"])
        resolver = nf["check_runs"]["check_runs"][0]
        leaf = [
            {
                "id": 2000 + idx,
                "name": f"Selective extension CI (pg_permissions) / {job}",
                "status": "completed",
                "conclusion": "success",
                "app": {"id": 15368},
                "check_suite": {"id": 3001},
            }
            for idx, job in enumerate(
                [
                    "Resolve extension and PostgreSQL matrix",
                    "PostgreSQL 15 / Windows x64",
                    "PostgreSQL 19 / Windows x64",
                ],
                start=2,
            )
        ]
        nf["check_runs"] = {"total_count": 1 + len(leaf), "check_runs": [resolver] + leaf}
        return nf

    def test_tc03b_verify_normal_pr_leaf_check_runs(self):
        nf = self._leaf_fixture()
        out = route.verify_normal_migration_pr(**nf, expected_extensions=["pg_permissions"])
        self.assertEqual(out["route"], "normal_migration_pr")
        self.assertEqual(out["launchTargets"], ["pg_permissions"])

    def test_tc03c_verify_normal_pr_leaf_negatives(self):
        # one leaf job failed
        nf = self._leaf_fixture()
        nf["check_runs"]["check_runs"][2]["conclusion"] = "failure"
        self.assertAuditError(audit.CPMA_REQUIRED_CHECK_DENIED, route.verify_normal_migration_pr, **nf)

        # matrix-resolve leaf job missing
        nf = self._leaf_fixture()
        del nf["check_runs"]["check_runs"][1]
        self.assertAuditError(audit.CPMA_REQUIRED_CHECK_DENIED, route.verify_normal_migration_pr, **nf)

        # duplicate leaf job name
        nf = self._leaf_fixture()
        nf["check_runs"]["check_runs"].append(dict(nf["check_runs"]["check_runs"][2]))
        self.assertAuditError(audit.CPMA_REQUIRED_CHECK_DENIED, route.verify_normal_migration_pr, **nf)

        # matrix-resolve leaf job only (no build leaf jobs)
        nf = self._leaf_fixture()
        nf["check_runs"]["check_runs"] = nf["check_runs"]["check_runs"][:2]
        nf["check_runs"]["total_count"] = 2
        self.assertAuditError(audit.CPMA_REQUIRED_CHECK_DENIED, route.verify_normal_migration_pr, **nf)

        # mixed caller-level and leaf check runs
        nf = self._leaf_fixture()
        nf["check_runs"]["check_runs"].append(
            {
                "id": 2099,
                "name": "Selective extension CI (pg_permissions)",
                "status": "completed",
                "conclusion": "success",
                "app": {"id": 15368},
                "check_suite": {"id": 3001},
            }
        )
        nf["check_runs"]["total_count"] = len(nf["check_runs"]["check_runs"])
        self.assertAuditError(audit.CPMA_REQUIRED_CHECK_DENIED, route.verify_normal_migration_pr, **nf)

    # TC-04 (NP8-04, NP8-08): Normal PR verification rejections
    def test_tc04_verify_normal_pr_negatives(self):
        # 1-parent squash commit
        nf = _normal_pr_fixture()
        nf["commit"]["parents"] = [{"sha": BEFORE_SHA}]
        self.assertAuditError(audit.CPMA_NORMAL_PR_NOT_MERGE_COMMIT, route.verify_normal_migration_pr, **nf)

        # resolver failed
        nf = _normal_pr_fixture()
        nf["check_runs"]["check_runs"][0]["conclusion"] = "failure"
        self.assertAuditError(audit.CPMA_REQUIRED_CHECK_DENIED, route.verify_normal_migration_pr, **nf)

        # selective CI failed
        nf = _normal_pr_fixture()
        nf["check_runs"]["check_runs"][1]["conclusion"] = "failure"
        self.assertAuditError(audit.CPMA_REQUIRED_CHECK_DENIED, route.verify_normal_migration_pr, **nf)

        # boolean SHA evidence passed
        nf = _normal_pr_fixture()
        nf["merge_sha"] = "true"
        self.assertAuditError(audit.CPMA_BOOLEAN_SHA_EVIDENCE_FORBIDDEN, route.verify_normal_migration_pr, **nf)

        nf = _normal_pr_fixture()
        self.assertAuditError(
            audit.CPMA_BOOLEAN_SHA_EVIDENCE_FORBIDDEN,
            route.verify_normal_migration_pr,
            **nf,
            postmerge_reusable_input={"verified_signed_build_intent": "true"},
        )

    # TC-05: Central candidate audit single-upstream (pg_permissions)
    def test_tc05_central_candidate_single_upstream_passes(self):
        fx = _build_fixture(extension="pg_permissions", today=date(2026, 11, 29))
        res = audit.verify_central_candidate_postmerge(**fx)
        self.assertEqual(res["status"], "MERGED_CENTRAL_CANDIDATE_NONPUBLISHING")
        self.assertEqual(res["mainMergeSha"], AFTER_SHA)
        self.assertEqual(res["mergeCommitParentCount"], 2)
        self.assertEqual(res["evidenceShaSource"], "json_artifact_only")
        self.assertIs(res["booleanOutputNotShaEvidence"], True)
        self.assertEqual(res["maintainedMajors"], [15, 16, 17, 18, 19])
        for flag in audit.NONPUBLISHING_FIELDS:
            self.assertIs(res[flag], False)

    # TC-06: Central candidate audit perPostgresql (pgaudit) + explicit today PG14 EOL handling
    def test_tc06_central_candidate_per_pg_and_eol_today(self):
        manifest = _per_pg_manifest("pgaudit")
        # After PG14 EOL (2026-11-12) -> PG14 excluded
        fx_after = _build_fixture(extension="pgaudit", manifest=manifest, today=date(2026, 11, 29))
        res_after = audit.verify_central_candidate_postmerge(**fx_after)
        self.assertEqual(res_after["maintainedMajors"], [15, 16, 17, 18, 19])
        pin16 = [p for p in res_after["upstreamPins"] if p["major"] == 16][0]
        self.assertEqual(pin16["commit"], UPSTREAM_COMMIT_16)

        # Before PG14 EOL -> PG14 included
        fx_before = _build_fixture(extension="pgaudit", manifest=manifest, today=date(2026, 11, 1))
        res_before = audit.verify_central_candidate_postmerge(**fx_before)
        self.assertEqual(res_before["maintainedMajors"], [14, 15, 16, 17, 18, 19])

    # TC-07: Live runner integration with mocked allowlisted GET API
    def test_tc07_live_runner_end_to_end(self):
        fx = _build_fixture(extension="pg_permissions", today=date(2026, 11, 29))
        responses = {
            "repos/pgextwin/build/branches/main": fx["branch"],
            f"repos/pgextwin/build/commits/{AFTER_SHA}": fx["commit"],
            f"repos/pgextwin/build/commits/{AFTER_SHA}/pulls?per_page=100": fx["linked_pulls"],
            f"repos/pgextwin/build/pulls/{PR_NUMBER}": fx["pr"],
            f"repos/pgextwin/build/pulls/{PR_NUMBER}/files?per_page=100": fx["pr_files"],
            f"repos/pgextwin/build/commits/{HEAD_SHA}": fx["head_commit"],
            f"repos/pgextwin/build/contents/extensions/pg_permissions/extension.json?ref={AFTER_SHA}": fx["manifest_source"],
            f"repos/pgextwin/build/contents/metadata/automation-fleet.json?ref={AFTER_SHA}": _contents_payload(
                "metadata/automation-fleet.json", FLEET_META
            ),
            f"repos/pgextwin/build/contents/metadata/postgresql.json?ref={AFTER_SHA}": _contents_payload(
                "metadata/postgresql.json", PG_META
            ),
            f"repos/pgextwin/build/contents/metadata/postgresql-admission.json?ref={AFTER_SHA}": _contents_payload(
                "metadata/postgresql-admission.json", ADMISSION_META
            ),
            f"repos/pgextwin/build/contents/metadata/local-candidate-authority.json?ref={AFTER_SHA}": _contents_payload(
                "metadata/local-candidate-authority.json", LOCAL_AUTH_META
            ),
            f"repos/pgextwin/build/commits/{HEAD_SHA}/check-runs?per_page=100": fx["head_check_runs"],
            f"repos/pgextwin/build/actions/runs?head_sha={HEAD_SHA}&per_page=100": fx["head_workflow_runs"],
            "apps/pgextwin-fleet-candidate": fx["origin_app"],
            f"repos/pgextwin/build/actions/runs/{ORIGIN_RUN_ID}": fx["origin_run"],
            f"repos/pgextwin/build/actions/runs/{ORIGIN_RUN_ID}/attempts/1/jobs?per_page=100": fx["origin_jobs"],
            f"repos/pgextwin/build/actions/runs/{ORIGIN_RUN_ID}/artifacts?per_page=100": fx["origin_artifacts"],
        }
        seen_paths = []

        def fake_get(path):
            seen_paths.append(path)
            if path not in responses:
                raise AssertionError(f"unexpected GET path: {path}")
            return deepcopy(responses[path])

        result = live.run_live_audit(
            repository="pgextwin/build",
            event_name="push",
            ref="refs/heads/main",
            github_sha=AFTER_SHA,
            audit_run_id=AUDIT_RUN_ID,
            run_attempt=1,
            event=fx["event"],
            expected_extension="pg_permissions",
            expected_candidate_branch=fx["expected_candidate_branch"],
            expected_candidate_pr=str(PR_NUMBER),
            expected_merge_sha=AFTER_SHA,
            reusable_workflow_sha=AFTER_SHA,
            today=date(2026, 11, 29),
            api_get=fake_get,
        )
        self.assertTrue(seen_paths)
        self.assertFalse(any("?ref=main" in p for p in seen_paths))
        with tempfile.TemporaryDirectory() as tmp:
            out_file = Path(tmp) / "central-postmerge-candidate-audit.json"
            gh_out = Path(tmp) / "github_output.txt"
            live.write_verified_output(result, out_file, gh_out)
            self.assertTrue(out_file.is_file())
            written = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(written["mainMergeSha"], AFTER_SHA)
            gh_out_text = gh_out.read_text(encoding="utf-8")
            self.assertEqual(gh_out_text.strip(), "extension=pg_permissions")
            self.assertNotIn("allowed=", gh_out_text)
            self.assertNotIn("verified_signed_build_intent", gh_out_text)

    # TC-08: extract_merge_sha_from_artifact extracts 40-hex SHA strictly from JSON artifact
    def test_tc08_extract_merge_sha_from_artifact(self):
        fx = _build_fixture()
        artifact = audit.verify_central_candidate_postmerge(**fx)
        extracted = route.extract_merge_sha_from_artifact(artifact)
        self.assertEqual(extracted, AFTER_SHA)

    # TC-09 (NP8-01): Normal / manual PR directly fed into central candidate audit -> rejected
    def test_tc09_np8_01_non_candidate_pr_rejected(self):
        fx = _build_fixture()
        fx["pr"]["head"]["ref"] = "feat/manual-update"
        fx["pr"]["body"] = "Manual update by maintainer"
        fx["pr"]["user"] = {"login": "ShutenOishi", "type": "User", "id": 12345}
        self.assertAuditError(audit.CPMA_NOT_CENTRAL_CANDIDATE, audit.verify_central_candidate_postmerge, **fx)

    # TC-10 (NP8-02, NP8-03): Candidate signals present but malformed -> NEVER silently skipped as normal PR
    def test_tc10_np8_02_03_malformed_candidate_never_silently_skipped(self):
        # NP8-02: auto-candidate branch with marker stripped
        fx = _build_fixture()
        fx["pr"]["body"] = "Stripped markers"
        self.assertAuditError(
            audit.CPMA_CANDIDATE_MARKER_MISMATCH,
            route.classify_push,
            repository="pgextwin/build",
            before=BEFORE_SHA,
            after=AFTER_SHA,
            commit=fx["commit"],
            linked_pulls=fx["linked_pulls"],
            pr=fx["pr"],
            pr_files=fx["pr_files"],
        )

        # NP8-03: normal branch name carrying candidate marker or bot author
        fx2 = _build_fixture()
        fx2["pr"]["head"]["ref"] = "feat/disguised"
        self.assertAuditError(
            audit.CPMA_CANDIDATE_MARKER_MISMATCH,
            route.classify_push,
            repository="pgextwin/build",
            before=BEFORE_SHA,
            after=AFTER_SHA,
            commit=fx2["commit"],
            linked_pulls=fx2["linked_pulls"],
            pr=fx2["pr"],
            pr_files=fx2["pr_files"],
        )

    # TC-11 (NP8-05, NP8-06, NP8-07): Legacy-only inputs rejected
    def test_tc11_np8_05_06_07_legacy_only_inputs_rejected(self):
        # NP8-05: config/extension.json
        fx = _build_fixture()
        fx["commit"]["files"][0]["filename"] = "config/extension.json"
        fx["pr_files"][0]["filename"] = "config/extension.json"
        fx["head_commit"]["files"][0]["filename"] = "config/extension.json"
        self.assertAuditError(audit.CPMA_LEGACY_ONLY_INPUT_REJECTED, audit.verify_central_candidate_postmerge, **fx)

        # NP8-06: 2-segment auto-candidate/<20hex>
        fx = _build_fixture()
        fx["pr"]["head"]["ref"] = f"auto-candidate/{CANDIDATE_ID}"
        self.assertAuditError(audit.CPMA_LEGACY_ONLY_INPUT_REJECTED, audit.verify_central_candidate_postmerge, **fx)

        # NP8-07a: legacy per-extension repo pgextwin/pg_permissions
        fx = _build_fixture()
        fx["repository"] = "pgextwin/pg_permissions"
        self.assertAuditError(audit.CPMA_LEGACY_ONLY_INPUT_REJECTED, audit.verify_central_candidate_postmerge, **fx)

        # NP8-07b: legacy required check "Windows required summary"
        fx = _build_fixture()
        fx["branch"]["protection"]["required_status_checks"]["checks"] = [
            {"context": "Windows required summary", "app_id": 15368}
        ]
        self.assertAuditError(audit.CPMA_LEGACY_ONLY_INPUT_REJECTED, audit.verify_central_candidate_postmerge, **fx)

    # TC-12 (NP8-08, NP8-09): Boolean SHA evidence rejected
    def test_tc12_np8_08_09_boolean_sha_evidence_forbidden(self):
        for bad in (True, False, "true", "false", "True", "False", "1", "0"):
            with self.subTest(bad=bad):
                self.assertAuditError(
                    audit.CPMA_BOOLEAN_SHA_EVIDENCE_FORBIDDEN,
                    route.extract_merge_sha_from_artifact,
                    bad,
                )

        self.assertAuditError(
            audit.CPMA_BOOLEAN_SHA_EVIDENCE_FORBIDDEN,
            route.extract_merge_sha_from_artifact,
            {"verified_signed_build_intent": "true"},
        )

        valid = audit.verify_central_candidate_postmerge(**_build_fixture())
        for mut in (
            lambda d: d.update(mainMergeSha=True),
            lambda d: d.update(mainMergeSha="true"),
            lambda d: d.update(evidenceShaSource="workflow_output"),
            lambda d: d.update(booleanOutputNotShaEvidence=False),
        ):
            bad_doc = deepcopy(valid)
            mut(bad_doc)
            self.assertAuditError(
                audit.CPMA_BOOLEAN_SHA_EVIDENCE_FORBIDDEN,
                route.extract_merge_sha_from_artifact,
                bad_doc,
            )

    # TC-13 (NP8-12, NP8-13, CB70-03): Cross-extension path and prefix collision rejected
    def test_tc13_np8_12_13_cb70_03_cross_extension_rejected(self):
        # NP8-12: pg_permissions branch touching pg_bigm
        fx = _build_fixture(extension="pg_permissions")
        fx["commit"]["files"][0]["filename"] = "extensions/pg_bigm/extension.json"
        self.assertAuditError(audit.CPMA_CROSS_EXTENSION_PATH, audit.verify_central_candidate_postmerge, **fx)

        # NP8-13: pg_bigm branch touching pg_bigm_extra (prefix collision)
        fx2 = _build_fixture(extension="pg_bigm", manifest=_single_upstream_manifest("pg_bigm"))
        fx2["commit"]["files"].append(
            {"filename": "extensions/pg_bigm_extra/extension.json", "status": "modified", "sha": "9" * 40}
        )
        self.assertAuditError(audit.CPMA_CROSS_EXTENSION_PATH, audit.verify_central_candidate_postmerge, **fx2)

    # TC-14 (NP8-14, NP8-15): Non-manifest changes and non-modified statuses rejected
    def test_tc14_np8_14_15_non_manifest_and_status_rejected(self):
        # NP8-14: adapter.ps1 or 2 files
        fx = _build_fixture()
        fx["commit"]["files"][0]["filename"] = "extensions/pg_permissions/adapter.ps1"
        self.assertAuditError(audit.CPMA_NON_MANIFEST_CHANGE, audit.verify_central_candidate_postmerge, **fx)

        fx2 = _build_fixture()
        fx2["commit"]["files"].append(
            {"filename": "extensions/pg_permissions/README.md", "status": "modified", "sha": "8" * 40}
        )
        self.assertAuditError(audit.CPMA_NON_MANIFEST_CHANGE, audit.verify_central_candidate_postmerge, **fx2)

        # NP8-15: added / removed / renamed / copied / changed
        for status in ("added", "removed", "renamed", "copied", "changed"):
            with self.subTest(status=status):
                fx3 = _build_fixture()
                fx3["commit"]["files"][0]["status"] = status
                if status in ("renamed", "copied"):
                    fx3["commit"]["files"][0]["previous_filename"] = "extensions/pg_permissions/old.json"
                self.assertAuditError(audit.CPMA_NON_MANIFEST_CHANGE, audit.verify_central_candidate_postmerge, **fx3)

    # TC-15 (NP8-16): P3..P7 / P5 paths rejected with CPMA_LOCAL_AUTH_SCOPE_DENIED
    def test_tc15_np8_16_p3_to_p7_paths_denied(self):
        for bad_path in (
            "scripts/central-postmerge-audit.py",
            ".github/workflows/central-postmerge-candidate-audit.yml",
            ".github/workflows/validate.yml",
            "metadata/automation-fleet.json",
            "docs/README.md",
            "README.md",
        ):
            with self.subTest(path=bad_path):
                fx = _build_fixture()
                fx["commit"]["files"].append({"filename": bad_path, "status": "modified", "sha": "7" * 40})
                self.assertAuditError(audit.CPMA_LOCAL_AUTH_SCOPE_DENIED, audit.verify_central_candidate_postmerge, **fx)

    # TC-16 (NP8-17): 1-parent squash, swapped parents, head parent mismatch
    def test_tc16_np8_17_invalid_merge_lineage(self):
        fx = _build_fixture()
        fx["commit"]["parents"] = [{"sha": BEFORE_SHA}]
        self.assertAuditError(audit.CPMA_INVALID_MERGE_LINEAGE, audit.verify_central_candidate_postmerge, **fx)

        fx = _build_fixture()
        fx["commit"]["parents"] = [{"sha": HEAD_SHA}, {"sha": BEFORE_SHA}]
        self.assertAuditError(audit.CPMA_INVALID_MERGE_LINEAGE, audit.verify_central_candidate_postmerge, **fx)

        fx = _build_fixture()
        fx["head_commit"]["parents"] = [{"sha": "9" * 40}]
        self.assertAuditError(audit.CPMA_INVALID_MERGE_LINEAGE, audit.verify_central_candidate_postmerge, **fx)

    # TC-17 (NP8-18, NP8-19): Event context & protected main failures
    def test_tc17_np8_18_19_event_and_branch_protection(self):
        for mut in (
            lambda f: f.update(event_name="workflow_dispatch"),
            lambda f: f.update(event_name="pull_request"),
            lambda f: f.update(ref="refs/heads/other"),
            lambda f: f.update(run_attempt=2),
            lambda f: f["event"].update(created=True),
            lambda f: f["event"].update(deleted=True),
            lambda f: f["event"].update(commits=[{"id": AFTER_SHA}, {"id": HEAD_SHA}]),
        ):
            fx = _build_fixture()
            mut(fx)
            self.assertAuditError(audit.CPMA_INVALID_EVENT_CONTEXT, audit.verify_central_candidate_postmerge, **fx)

        for mut in (
            lambda f: f["branch"].update(protected=False),
            lambda f: f["branch"]["commit"].update(sha="9" * 40),
            lambda f: f["branch"]["protection"]["required_status_checks"].update(checks=[]),
        ):
            fx = _build_fixture()
            mut(fx)
            self.assertAuditError(audit.CPMA_MAIN_NOT_PROTECTED, audit.verify_central_candidate_postmerge, **fx)

    # TC-18 (NP8-20, NP8-21): Unauthorized merge actor & PR identity mismatch
    def test_tc18_np8_20_21_actor_and_pr_identity(self):
        fx = _build_fixture()
        fx["event"]["sender"]["login"] = "github-actions[bot]"
        self.assertAuditError(audit.CPMA_UNAUTHORIZED_MERGE_ACTOR, audit.verify_central_candidate_postmerge, **fx)

        fx = _build_fixture()
        fx["pr"]["merged_by"]["login"] = "other-user"
        self.assertAuditError(audit.CPMA_UNAUTHORIZED_MERGE_ACTOR, audit.verify_central_candidate_postmerge, **fx)

        for mut in (
            lambda f: f.update(linked_pulls=[]),
            lambda f: f.update(linked_pulls=[{"number": PR_NUMBER}, {"number": PR_NUMBER + 1}]),
            lambda f: f["pr"].update(merged=False),
            lambda f: f["pr"].update(draft=True),
            lambda f: f["pr"].update(merge_commit_sha="9" * 40),
            lambda f: f["pr"]["head"]["repo"].update(full_name="evil/build"),
        ):
            fx = _build_fixture()
            mut(fx)
            self.assertAuditError(audit.CPMA_PR_IDENTITY_MISMATCH, audit.verify_central_candidate_postmerge, **fx)

    # TC-19 (NP8-22, NP8-23): Candidate marker & caller input cross-check failures
    def test_tc19_np8_22_23_marker_and_caller_inputs(self):
        for bad_body in (
            "no marker at all",
            f"<!-- pgextwin-candidate:v1:{CANDIDATE_ID} -->\n<!-- pgextwin-candidate:v1:{CANDIDATE_ID} -->",
            "<!-- pgextwin-candidate:v1:ffffffffffffffffffff -->",
        ):
            fx = _build_fixture()
            fx["pr"]["body"] = bad_body
            self.assertAuditError(audit.CPMA_CANDIDATE_MARKER_MISMATCH, audit.verify_central_candidate_postmerge, **fx)

        for field, val in (
            ("expected_extension", "pg_bigm"),
            ("expected_candidate_branch", f"auto-candidate/pg_bigm/{CANDIDATE_ID}"),
            ("expected_candidate_pr", "9999"),
            ("expected_merge_sha", "9" * 40),
        ):
            fx = _build_fixture()
            fx[field] = val
            self.assertAuditError(audit.CPMA_CALLER_INPUT_MISMATCH, audit.verify_central_candidate_postmerge, **fx)

    # TC-20 (NP8-24): Blob SHA-1 tampering, PR/commit SHA mismatch, declaration error, duplicate JSON key
    def test_tc20_np8_24_manifest_and_blob_integrity(self):
        # Tampered base64 content while keeping old sha
        fx = _build_fixture()
        tampered = _single_upstream_manifest("pg_permissions")
        tampered["upstream"]["version"] = "9.9"
        fx["manifest_source"]["content"] = base64.b64encode(json.dumps(tampered).encode("utf-8")).decode("ascii")
        self.assertAuditError(audit.CPMA_MANIFEST_INVALID, audit.verify_central_candidate_postmerge, **fx)

        # commit.files vs pr_files sha mismatch
        fx = _build_fixture()
        fx["pr_files"][0]["sha"] = "9" * 40
        self.assertAuditError(audit.CPMA_MANIFEST_INVALID, audit.verify_central_candidate_postmerge, **fx)

        # manifest name != extension
        bad_manifest = _single_upstream_manifest("pg_bigm")
        fx = _build_fixture(extension="pg_permissions", manifest=bad_manifest)
        self.assertAuditError(audit.CPMA_MANIFEST_INVALID, audit.verify_central_candidate_postmerge, **fx)

        # Duplicate JSON key in manifest
        dup_raw = b'{"schemaVersion":1,"schemaVersion":1,"name":"pg_permissions"}'
        fx = _build_fixture()
        dup_src = _contents_payload("extensions/pg_permissions/extension.json", dup_raw)
        fx["manifest_source"] = dup_src
        fx["commit"]["files"][0]["sha"] = dup_src["sha"]
        fx["pr_files"][0]["sha"] = dup_src["sha"]
        fx["head_commit"]["files"][0]["sha"] = dup_src["sha"]
        self.assertAuditError(audit.CPMA_MANIFEST_INVALID, audit.verify_central_candidate_postmerge, **fx)

    # TC-21 (NP8-25): Origin author, marker, schedule run, artifact mismatches
    def test_tc21_np8_25_origin_denied(self):
        # Genuine fresh schedule Run independent fixture (distinct run, PR, SHAs, extension,
        # regeneration metadata, and "Preserve central authorization evidence" step binding).
        def _fresh_schedule_run_fixture():
            ext = "pg_bigm"
            fresh_before = "8" * 40
            fresh_head = "9" * 40
            fresh_after = "a" * 40
            fresh_run_id = 5500001001
            fresh_audit_run_id = 5500002001
            predecessor_pr = 905
            fresh_pr = 910
            predecessor_cid = "11223344556677889900"
            fresh_cid = "aabbccddeeff00112233"
            fresh_decision_art_id = 6600001001
            fresh_origin_art_id = 6600001002
            fresh_auth_art_id = 6600001003
            manifest = _single_upstream_manifest(ext)
            manifest["upstream"] = {
                "repository": "pgbigm/pg_bigm",
                "ref": "v1.2-20240606",
                "version": "1.2.20240606",
                "commit": "c" * 40,
            }
            manifest["packaging"]["files"][0]["path"] = "pg_bigm.dll"
            manifest["packaging"]["files"][0]["destination"] = "lib/pg_bigm.dll"
            manifest["packaging"]["packageInfo"] = ["pg_bigm 1.2.20240606"]
            manifest_path = f"extensions/{ext}/extension.json"
            manifest_source = _contents_payload(manifest_path, manifest)
            blob_sha = manifest_source["sha"]
            branch_name = f"auto-candidate/{ext}/{fresh_cid}"
            origin_record = {
                "schemaVersion": 1,
                "repository": "pgextwin/build",
                "repositoryId": APP_CFG["buildRepositoryId"],
                "appId": APP_CFG["appId"],
                "botUserId": APP_CFG["botUserId"],
                "baseSha": fresh_before,
                "headSha": fresh_head,
                "manifestBlob": blob_sha,
                "runId": fresh_run_id,
                "runAttempt": 1,
                "runSha": fresh_before,
                "decisionArtifactId": fresh_decision_art_id,
                "regeneration": {
                    "predecessorCandidateId": predecessor_cid,
                    "predecessorPrNumber": predecessor_pr,
                },
                "decision": {
                    "schemaVersion": 1,
                    "status": "candidate",
                    "releasePolicy": "automatic-signed-schedule",
                    "extension": ext,
                    "repository": manifest["upstream"]["repository"],
                    "candidateId": fresh_cid,
                    "branch": branch_name,
                    "firstRelease": False,
                },
            }
            pr_body = (
                f"Automated central candidate update for {ext}.\n"
                f"<!-- pgextwin-candidate:v1:{fresh_cid} -->\n"
                f"Regenerated from closed PR [#{predecessor_pr}](https://github.com/pgextwin/build/pull/{predecessor_pr}) "
                f"(candidate `{predecessor_cid}`).\n"
                f"{fleet_origin.marker(origin_record)}\n"
            )
            origin_artifact_name = (
                "candidate-origin-build-"
                + hashlib.sha256(fleet_origin.proof_bytes(origin_record, fresh_pr)).hexdigest()
            )
            file_entry = {"filename": manifest_path, "status": "modified", "sha": blob_sha}
            wf_ref = {
                "id": fresh_run_id,
                "repository_id": APP_CFG["buildRepositoryId"],
                "head_repository_id": APP_CFG["buildRepositoryId"],
                "head_branch": "main",
                "head_sha": fresh_before,
            }
            fx_fresh = {
                "repository": "pgextwin/build",
                "event_name": "push",
                "ref": "refs/heads/main",
                "github_sha": fresh_after,
                "audit_run_id": fresh_audit_run_id,
                "run_attempt": 1,
                "event": {
                    "ref": "refs/heads/main",
                    "before": fresh_before,
                    "after": fresh_after,
                    "created": False,
                    "deleted": False,
                    "repository": {"id": APP_CFG["buildRepositoryId"], "full_name": "pgextwin/build"},
                    "sender": {"login": "ShutenOishi"},
                    "commits": [{"id": fresh_after}],
                },
                "branch": {
                    "name": "main",
                    "protected": True,
                    "commit": {"sha": fresh_after},
                    "protection": {
                        "required_status_checks": {
                            "checks": [{"context": "resolver", "app_id": 15368}],
                        }
                    },
                },
                "commit": {
                    "sha": fresh_after,
                    "parents": [{"sha": fresh_before}, {"sha": fresh_head}],
                    "files": [deepcopy(file_entry)],
                },
                "linked_pulls": [{"number": fresh_pr}],
                "pr": {
                    "number": fresh_pr,
                    "state": "closed",
                    "merged": True,
                    "draft": False,
                    "merge_commit_sha": fresh_after,
                    "merged_by": {"login": "ShutenOishi"},
                    "user": {
                        "login": APP_CFG["slug"] + "[bot]",
                        "type": "Bot",
                        "id": APP_CFG["botUserId"],
                    },
                    "performed_via_github_app": {"id": APP_CFG["appId"]},
                    "base": {
                        "ref": "main",
                        "sha": fresh_before,
                        "repo": {"id": APP_CFG["buildRepositoryId"], "full_name": "pgextwin/build"},
                    },
                    "head": {
                        "ref": branch_name,
                        "sha": fresh_head,
                        "repo": {"id": APP_CFG["buildRepositoryId"], "full_name": "pgextwin/build"},
                    },
                    "body": pr_body,
                },
                "pr_files": [deepcopy(file_entry)],
                "head_commit": {
                    "sha": fresh_head,
                    "parents": [{"sha": fresh_before}],
                    "files": [deepcopy(file_entry)],
                },
                "manifest_source": manifest_source,
                "fleet_metadata": deepcopy(FLEET_META),
                "postgresql_metadata": deepcopy(PG_META),
                "admission_metadata": deepcopy(ADMISSION_META),
                "head_check_runs": {
                    "total_count": 2,
                    "check_runs": [
                        {
                            "id": 15110000001,
                            "name": "resolver",
                            "status": "completed",
                            "conclusion": "success",
                            "app": {"id": 15368},
                            "check_suite": {"id": 13490000001},
                        },
                        {
                            "id": 15110000002,
                            "name": f"Selective extension CI ({ext})",
                            "status": "completed",
                            "conclusion": "success",
                            "app": {"id": 15368},
                            "check_suite": {"id": 13490000001},
                        },
                    ],
                },
                "head_workflow_runs": {
                    "total_count": 1,
                    "workflow_runs": [
                        {
                            "id": 55199999000,
                            "path": ".github/workflows/validate.yml",
                            "event": "pull_request",
                            "head_sha": fresh_head,
                            "status": "completed",
                            "conclusion": "success",
                            "check_suite_id": 13490000001,
                        }
                    ],
                },
                "origin_run": {
                    "id": fresh_run_id,
                    "event": "schedule",
                    "path": ".github/workflows/fleet-upstream-watch.yml",
                    "head_branch": "main",
                    "head_sha": fresh_before,
                    "run_attempt": 1,
                    "status": "completed",
                    "conclusion": "success",
                    "repository": {"id": APP_CFG["buildRepositoryId"], "full_name": "pgextwin/build"},
                    "head_repository": {"id": APP_CFG["buildRepositoryId"], "full_name": "pgextwin/build"},
                },
                "origin_jobs": {
                    "total_count": 2,
                    "jobs": [
                        {
                            "name": "readonly-fleet",
                            "run_id": fresh_run_id,
                            "run_attempt": 1,
                            "head_sha": fresh_before,
                            "status": "completed",
                            "conclusion": "success",
                            "steps": [],
                        },
                        {
                            "name": f"fleet-candidate / Bind fleet candidate {ext}",
                            "run_id": fresh_run_id,
                            "run_attempt": 1,
                            "head_sha": fresh_before,
                            "status": "completed",
                            "conclusion": "success",
                            "steps": [
                                {
                                    "name": "Preserve exact App candidate origin",
                                    "status": "completed",
                                    "conclusion": "success",
                                },
                                {
                                    "name": "Preserve central authorization evidence",
                                    "status": "completed",
                                    "conclusion": "success",
                                },
                            ],
                        },
                    ],
                },
                "origin_artifacts": {
                    "total_count": 3,
                    "artifacts": [
                        {
                            "id": fresh_decision_art_id,
                            "name": f"candidate-decision-{ext}",
                            "expired": False,
                            "digest": "sha256:" + "d" * 64,
                            "size_in_bytes": 512,
                            "workflow_run": deepcopy(wf_ref),
                        },
                        {
                            "id": fresh_origin_art_id,
                            "name": origin_artifact_name,
                            "expired": False,
                            "digest": "sha256:" + "e" * 64,
                            "size_in_bytes": 512,
                            "workflow_run": deepcopy(wf_ref),
                        },
                        {
                            "id": fresh_auth_art_id,
                            "name": f"central-auth-evidence-{ext}",
                            "expired": False,
                            "digest": "sha256:" + "f" * 64,
                            "size_in_bytes": 512,
                            "workflow_run": deepcopy(wf_ref),
                        },
                    ],
                },
                "origin_app": {
                    "id": APP_CFG["appId"],
                    "slug": APP_CFG["slug"],
                    "owner": {"login": "pgextwin"},
                },
                "origin_run_compare": None,
                "local_auth_policy": deepcopy(LOCAL_AUTH_META),
                "expected_extension": ext,
                "expected_candidate_branch": branch_name,
                "expected_candidate_pr": str(fresh_pr),
                "expected_merge_sha": fresh_after,
                "reusable_workflow_sha": fresh_after,
                "today": date(2026, 11, 29),
            }
            return fx_fresh, origin_record, predecessor_pr, predecessor_cid

        fresh_fx, fresh_origin_record, pred_pr, pred_cid = _fresh_schedule_run_fixture()
        # Verify "Preserve central authorization evidence" step binding matches the live workflow contract.
        writer_wf = yaml.load(
            (ROOT / ".github/workflows/local-authorized-candidate.yml").read_text(encoding="utf-8"),
            Loader=yaml.BaseLoader,
        )
        wf_step_names = {s.get("name") for s in writer_wf["jobs"]["execute"]["steps"]}
        self.assertIn("Preserve central authorization evidence", wf_step_names)
        writer_job = fresh_fx["origin_jobs"]["jobs"][1]
        auth_steps = [s for s in writer_job["steps"] if s["name"] == "Preserve central authorization evidence"]
        self.assertEqual(len(auth_steps), 1)
        self.assertEqual((auth_steps[0]["status"], auth_steps[0]["conclusion"]), ("completed", "success"))
        auth_arts = [a for a in fresh_fx["origin_artifacts"]["artifacts"]
                     if a["name"] == "central-auth-evidence-pg_bigm"]
        self.assertEqual(len(auth_arts), 1)
        self.assertEqual(auth_arts[0]["workflow_run"]["id"], fresh_fx["origin_run"]["id"])
        self.assertEqual(auth_arts[0]["workflow_run"]["head_sha"], fresh_fx["origin_run"]["head_sha"])

        successful = audit.verify_central_candidate_postmerge(**fresh_fx)
        self.assertEqual(successful["mainMergeSha"], fresh_fx["github_sha"])
        self.assertEqual(successful["candidatePr"], fresh_fx["pr"]["number"])
        self.assertEqual(successful["candidateId"], fresh_origin_record["decision"]["candidateId"])
        self.assertEqual(successful["candidateOrigin"]["runId"], fresh_fx["origin_run"]["id"])
        self.assertEqual(successful["candidateOrigin"]["runSha"], fresh_fx["origin_run"]["head_sha"])
        self.assertEqual(successful["candidateOrigin"]["decisionArtifactId"], fresh_origin_record["decisionArtifactId"])
        self.assertEqual(successful["candidateOrigin"]["originArtifactId"], fresh_fx["origin_artifacts"]["artifacts"][1]["id"])

        # Mixing predecessor PR number into origin artifact proof for successor PR is rejected.
        fx_mixed_pr, origin_rec, pred_pr_num, _ = _fresh_schedule_run_fixture()
        fx_mixed_pr["origin_artifacts"]["artifacts"][1]["name"] = (
            "candidate-origin-build-"
            + hashlib.sha256(fleet_origin.proof_bytes(origin_rec, pred_pr_num)).hexdigest()
        )
        self.assertAuditError(audit.CPMA_ORIGIN_DENIED, audit.verify_central_candidate_postmerge, **fx_mixed_pr)

        # Mixing predecessor candidateId in origin marker while merged PR is on successor branch is rejected.
        fx_mixed_cid, origin_rec, _, pred_cid_val = _fresh_schedule_run_fixture()
        bad_origin = deepcopy(origin_rec)
        bad_origin["decision"]["candidateId"] = pred_cid_val
        fx_mixed_cid["pr"]["body"] = (
            f"<!-- pgextwin-candidate:v1:{origin_rec['decision']['candidateId']} -->\n"
            f"{fleet_origin.marker(bad_origin)}\n"
        )
        self.assertAuditError(audit.CPMA_ORIGIN_DENIED, audit.verify_central_candidate_postmerge, **fx_mixed_cid)

        # Mixing a different schedule Run ID across origin_run, writer job, or preserved artifacts is rejected.
        other_run_id = fresh_fx["origin_run"]["id"] + 1
        fx_other_run, _, _, _ = _fresh_schedule_run_fixture()
        fx_other_run["origin_run"]["id"] = other_run_id
        self.assertAuditError(audit.CPMA_ORIGIN_DENIED, audit.verify_central_candidate_postmerge, **fx_other_run)

        fx_other_job, _, _, _ = _fresh_schedule_run_fixture()
        fx_other_job["origin_jobs"]["jobs"][1]["run_id"] = other_run_id
        self.assertAuditError(audit.CPMA_ORIGIN_DENIED, audit.verify_central_candidate_postmerge, **fx_other_job)

        for art_index in (0, 1):
            fx_other_art, _, _, _ = _fresh_schedule_run_fixture()
            fx_other_art["origin_artifacts"]["artifacts"][art_index]["workflow_run"]["id"] = other_run_id
            self.assertAuditError(audit.CPMA_ORIGIN_DENIED, audit.verify_central_candidate_postmerge, **fx_other_art)

        # Missing origin upload step on the writer job is rejected.
        fx_missing_upload, _, _, _ = _fresh_schedule_run_fixture()
        fx_missing_upload["origin_jobs"]["jobs"][1]["steps"] = [
            s for s in fx_missing_upload["origin_jobs"]["jobs"][1]["steps"]
            if s["name"] != "Preserve exact App candidate origin"
        ]
        self.assertAuditError(audit.CPMA_ORIGIN_DENIED, audit.verify_central_candidate_postmerge, **fx_missing_upload)

        # Human author spoofing candidate PR
        fx = _build_fixture()
        fx["pr"]["user"] = {"login": "ShutenOishi", "type": "User", "id": 12345}
        self.assertAuditError(audit.CPMA_ORIGIN_DENIED, audit.verify_central_candidate_postmerge, **fx)

        # Missing origin marker
        fx = _build_fixture()
        fx["pr"]["body"] = f"<!-- pgextwin-candidate:v1:{CANDIDATE_ID} -->\n"
        self.assertAuditError(audit.CPMA_ORIGIN_DENIED, audit.verify_central_candidate_postmerge, **fx)

        # Origin schedule run failed
        fx = _build_fixture()
        fx["origin_run"]["conclusion"] = "failure"
        self.assertAuditError(audit.CPMA_ORIGIN_DENIED, audit.verify_central_candidate_postmerge, **fx)

        # Origin artifact name mismatch
        fx = _build_fixture()
        fx["origin_artifacts"]["artifacts"][1]["name"] = "candidate-origin-build-" + "0" * 64
        self.assertAuditError(audit.CPMA_ORIGIN_DENIED, audit.verify_central_candidate_postmerge, **fx)

    # TC-22 (NP8-26..NP8-30): Required check, nonpublishing flags, schema, allowlist GET, no partial --out
    def test_tc22_np8_26_to_30_checks_flags_schema_allowlist_and_no_partial_out(self):
        # NP8-26: resolver failed / wrong app_id / selective CI failed
        fx = _build_fixture()
        fx["head_check_runs"]["check_runs"][0]["conclusion"] = "failure"
        self.assertAuditError(audit.CPMA_REQUIRED_CHECK_DENIED, audit.verify_central_candidate_postmerge, **fx)

        fx = _build_fixture()
        fx["head_check_runs"]["check_runs"][0]["app"]["id"] = 99999
        self.assertAuditError(audit.CPMA_REQUIRED_CHECK_DENIED, audit.verify_central_candidate_postmerge, **fx)

        fx = _build_fixture(selective_conclusion="failure")
        self.assertAuditError(audit.CPMA_REQUIRED_CHECK_DENIED, audit.verify_central_candidate_postmerge, **fx)

        # Matrix-expanded selective CI leaf check runs in verify_pr_head_checks
        def _candidate_leaf_fixture():
            fx_leaf = _build_fixture(selective_conclusion=None)
            resolver = fx_leaf["head_check_runs"]["check_runs"][0]
            leaves = [
                {
                    "id": 14110000100 + idx,
                    "name": f"Selective extension CI (pg_permissions) / {job}",
                    "status": "completed",
                    "conclusion": "success",
                    "app": {"id": 15368},
                    "check_suite": {"id": 12490000001},
                }
                for idx, job in enumerate(
                    [
                        "Resolve extension and PostgreSQL matrix",
                        "PostgreSQL 15 / Windows x64",
                        "PostgreSQL 19 / Windows x64",
                    ],
                    start=1,
                )
            ]
            fx_leaf["head_check_runs"] = {"total_count": 1 + len(leaves), "check_runs": [resolver] + leaves}
            return fx_leaf

        leaf_ok = audit.verify_central_candidate_postmerge(**_candidate_leaf_fixture())
        self.assertEqual(leaf_ok["requiredCheck"]["selectiveCiConclusion"], "success")

        # leaf job failed
        fx = _candidate_leaf_fixture()
        fx["head_check_runs"]["check_runs"][2]["conclusion"] = "failure"
        self.assertAuditError(audit.CPMA_REQUIRED_CHECK_DENIED, audit.verify_central_candidate_postmerge, **fx)

        # leaf job wrong app_id
        fx = _candidate_leaf_fixture()
        fx["head_check_runs"]["check_runs"][2]["app"]["id"] = 99999
        self.assertAuditError(audit.CPMA_REQUIRED_CHECK_DENIED, audit.verify_central_candidate_postmerge, **fx)

        # matrix-resolve leaf job missing
        fx = _candidate_leaf_fixture()
        del fx["head_check_runs"]["check_runs"][1]
        fx["head_check_runs"]["total_count"] -= 1
        self.assertAuditError(audit.CPMA_REQUIRED_CHECK_DENIED, audit.verify_central_candidate_postmerge, **fx)

        # matrix-resolve leaf job only (no build leaf jobs)
        fx = _candidate_leaf_fixture()
        fx["head_check_runs"]["check_runs"] = fx["head_check_runs"]["check_runs"][:2]
        fx["head_check_runs"]["total_count"] = 2
        self.assertAuditError(audit.CPMA_REQUIRED_CHECK_DENIED, audit.verify_central_candidate_postmerge, **fx)

        # duplicate leaf job name
        fx = _candidate_leaf_fixture()
        fx["head_check_runs"]["check_runs"].append(dict(fx["head_check_runs"]["check_runs"][2]))
        fx["head_check_runs"]["total_count"] += 1
        self.assertAuditError(audit.CPMA_REQUIRED_CHECK_DENIED, audit.verify_central_candidate_postmerge, **fx)

        # mixed caller-level and leaf check runs
        fx = _candidate_leaf_fixture()
        fx["head_check_runs"]["check_runs"].append(
            {
                "id": 14110000199,
                "name": "Selective extension CI (pg_permissions)",
                "status": "completed",
                "conclusion": "success",
                "app": {"id": 15368},
                "check_suite": {"id": 12490000001},
            }
        )
        fx["head_check_runs"]["total_count"] += 1
        self.assertAuditError(audit.CPMA_REQUIRED_CHECK_DENIED, audit.verify_central_candidate_postmerge, **fx)

        # NP8-27: nonpublishing 4 flags must be False
        for flag in audit.NONPUBLISHING_FIELDS:
            fx = _build_fixture()
            self.assertAuditError(
                audit.CPMA_NONPUBLISHING_VIOLATION,
                audit.verify_central_candidate_postmerge,
                **fx,
                nonpublishing_overrides={flag: True},
            )

        # NP8-28: schema unknown key / missing required key
        valid = audit.verify_central_candidate_postmerge(**_build_fixture())
        bad_extra = deepcopy(valid)
        bad_extra["unexpectedExtra"] = 1
        self.assertAuditError(audit.CPMA_SCHEMA_VALIDATION_FAILED, audit.validate_audit_artifact, bad_extra)

        bad_missing = deepcopy(valid)
        del bad_missing["auditRunId"]
        self.assertAuditError(audit.CPMA_SCHEMA_VALIDATION_FAILED, audit.validate_audit_artifact, bad_missing)

        # NP8-29: non-allowlisted GET / mutable ?ref=main
        for bad_path in (
            "repos/pgextwin/build/contents/extensions/pg_permissions/extension.json?ref=main",
            "repos/pgextwin/build/releases",
            "repos/pgextwin/pg_permissions/branches/main",
            "graphql",
        ):
            with self.subTest(bad_path=bad_path):
                self.assertAuditError(audit.CPMA_GITHUB_READ_FAILED, live.assert_allowlisted_path, bad_path)

        # NP8-30: refusal leaves NO partial --out file
        with tempfile.TemporaryDirectory() as tmp:
            out_file = Path(tmp) / "should-not-exist.json"
            event_file = Path(tmp) / "event.json"
            event_file.write_text(json.dumps({"before": "bad", "after": "bad"}), encoding="utf-8")
            import os

            old_env = os.environ.copy()
            try:
                os.environ["GITHUB_EVENT_PATH"] = str(event_file)
                os.environ["GITHUB_REPOSITORY"] = "pgextwin/build"
                os.environ["GITHUB_EVENT_NAME"] = "push"
                os.environ["GITHUB_REF"] = "refs/heads/main"
                os.environ["GITHUB_SHA"] = AFTER_SHA
                os.environ["GITHUB_RUN_ID"] = "1"
                os.environ["GITHUB_RUN_ATTEMPT"] = "1"
                rc = live.main(["--out", str(out_file)])
            finally:
                os.environ.clear()
                os.environ.update(old_env)
            self.assertNotEqual(rc, 0)
            self.assertFalse(out_file.exists())

    # TC-23 (NP8-10, NP8-11): Workflow structure, security gate negatives, local_auth_central P5
    def test_tc23_workflow_security_and_p5_registration(self):
        caller_text = (ROOT / ".github/workflows/central-postmerge-candidate-audit.yml").read_text(encoding="utf-8")
        reusable_text = (ROOT / ".github/workflows/automatic-postmerge-audit-readonly.yml").read_text(encoding="utf-8")
        upload_pin = "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9"

        self.assertEqual(security_test.central_postmerge_errors(caller_text, reusable_text, upload_pin), [])

        # NP8-10: removing pgextwin/build exclusion from observe fails security gate
        mut_np10 = reusable_text.replace("github.repository != 'pgextwin/build' &&", "", 1)
        self.assertTrue(security_test.central_postmerge_errors(caller_text, mut_np10, upload_pin))

        # NP8-11: injecting verified_signed_build_intent into caller or observe_central fails security gate
        mut_np11_caller = caller_text + "\n# verified_signed_build_intent\n"
        self.assertTrue(security_test.central_postmerge_errors(mut_np11_caller, reusable_text, upload_pin))
        mut_np11_reusable = reusable_text.replace(
            "id: central_audit", "id: intent_result"
        )
        self.assertTrue(security_test.central_postmerge_errors(caller_text, mut_np11_reusable, upload_pin))

        # Verify local_auth_central P5 registration
        self.assertIn("schema/central-postmerge-candidate-audit.schema.json", local_auth_central.P5_FILES)
        self.assertIn("central-postmerge-candidate-audit.yml", local_auth_central.P5_WORKFLOWS)
        self.assertIn("automatic-postmerge-audit-readonly.yml", local_auth_central.P5_WORKFLOWS)
        self.assertIn("*postmerge*", local_auth_central.P5_SCRIPT_PATTERNS)

        # Verify cancel-in-progress: false
        caller_doc = yaml.safe_load(caller_text)
        self.assertIs(caller_doc["concurrency"]["cancel-in-progress"], False)
        self.assertIs(caller_doc["jobs"]["audit_central_candidate"]["concurrency"]["cancel-in-progress"], False)

    # TC-24: Legacy backward compatibility (Route C)
    def test_tc24_legacy_backward_compatibility(self):
        reusable_text = (ROOT / ".github/workflows/automatic-postmerge-audit-readonly.yml").read_text(encoding="utf-8")
        # Legacy signed-build-intent output contract stays 100% intact
        legacy_intent_test.verify(reusable_text)
        # Legacy test-github-contents.py permissions extraction on first job stays 100% intact
        import re

        block = reusable_text.split("    permissions:\n", 1)[1].split("    steps:\n", 1)[0]
        permissions = dict(re.findall(r"^      ([a-z-]+): ([a-z]+)$", block, re.M))
        self.assertEqual(
            permissions,
            {"contents": "read", "actions": "read", "pull-requests": "read", "checks": "read"},
        )


if __name__ == "__main__":
    unittest.main()
