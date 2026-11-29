#!/usr/bin/env python3
"""Read-only GitHub REST GET live runner for central candidate postmerge audit (F21-12).

Only invokes allowlisted GET endpoints against pgextwin/build (and apps/pgextwin-fleet-candidate).
Never uses mutable ?ref=main, never writes to GitHub, never outputs boolean SHA evidence,
and writes --out only after all 10 verification stages and Draft 2020-12 schema validation pass.
"""
from __future__ import annotations

import argparse
from datetime import date
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))


def _load_script(module_name: str, filename: str):
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, SCRIPTS_DIR / filename)
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


audit = _load_script("central_postmerge_audit", "central-postmerge-audit.py")
import candidate_branch  # noqa: E402
import fleet_candidate_origin  # noqa: E402
import github_contents  # noqa: E402

MAX_API_BYTES = 3 * 1024 * 1024

GET_ALLOWLIST = (
    re.compile(r"^repos/pgextwin/build/branches/main\Z"),
    re.compile(r"^repos/pgextwin/build/commits/[0-9a-f]{40}\Z"),
    re.compile(r"^repos/pgextwin/build/commits/[0-9a-f]{40}/pulls\?per_page=100\Z"),
    re.compile(r"^repos/pgextwin/build/pulls/[1-9][0-9]*\Z"),
    re.compile(r"^repos/pgextwin/build/pulls/[1-9][0-9]*/files\?per_page=100\Z"),
    re.compile(r"^repos/pgextwin/build/commits/[0-9a-f]{40}/check-runs\?per_page=100\Z"),
    re.compile(r"^repos/pgextwin/build/actions/runs\?head_sha=[0-9a-f]{40}&per_page=100\Z"),
    re.compile(r"^repos/pgextwin/build/actions/runs/[1-9][0-9]*\Z"),
    re.compile(r"^repos/pgextwin/build/actions/runs/[1-9][0-9]*/attempts/1/jobs\?per_page=100\Z"),
    re.compile(r"^repos/pgextwin/build/actions/runs/[1-9][0-9]*/artifacts\?per_page=100\Z"),
    re.compile(r"^repos/pgextwin/build/contents/extensions/[a-z][a-z0-9_]*/extension\.json\?ref=[0-9a-f]{40}\Z"),
    re.compile(
        r"^repos/pgextwin/build/contents/metadata/"
        r"(automation-fleet|postgresql|postgresql-admission|local-candidate-authority|fleet-candidate-app)"
        r"\.json\?ref=[0-9a-f]{40}\Z"
    ),
    re.compile(r"^repos/pgextwin/build/compare/[0-9a-f]{40}\.\.\.[0-9a-f]{40}\Z"),
    re.compile(r"^apps/pgextwin-fleet-candidate\Z"),
)


def _fail(code: str, message: str) -> None:
    raise audit.CentralPostmergeAuditError(code, message)


def _require(condition: bool, code: str, message: str) -> None:
    if not condition:
        _fail(code, message)


def assert_allowlisted_path(path: str) -> None:
    _require(
        type(path) is str and any(pat.fullmatch(path) for pat in GET_ALLOWLIST),
        audit.CPMA_GITHUB_READ_FAILED,
        f"GitHub REST GET path is outside allowlist: {path}",
    )


def gh_get(path: str) -> object:
    assert_allowlisted_path(path)
    proc = subprocess.run(
        ["gh", "api", "--method", "GET", path],
        capture_output=True,
        text=True,
        timeout=45,
        check=False,
    )
    _require(
        proc.returncode == 0,
        audit.CPMA_GITHUB_READ_FAILED,
        f"gh api GET failed for {path}",
    )
    _require(
        len(proc.stdout.encode("utf-8")) <= MAX_API_BYTES,
        audit.CPMA_GITHUB_READ_FAILED,
        f"GitHub REST GET response exceeds size limit for {path}",
    )
    try:
        return json.loads(proc.stdout)
    except ValueError as exc:
        raise audit.CentralPostmergeAuditError(
            audit.CPMA_GITHUB_READ_FAILED, f"malformed JSON response for {path}"
        ) from exc


def run_live_audit(
    *,
    repository: str,
    event_name: str,
    ref: str,
    github_sha: str,
    audit_run_id: int,
    run_attempt: int,
    event: dict,
    expected_extension: str | None = None,
    expected_candidate_branch: str | None = None,
    expected_candidate_pr: str | int | None = None,
    expected_merge_sha: str | None = None,
    reusable_workflow_sha: str | None = None,
    today: date | None = None,
    api_get=gh_get,
) -> dict:
    """Fetch all required GitHub objects via allowlisted GET and run 10-stage verification."""
    def checked_get(path: str) -> object:
        assert_allowlisted_path(path)
        return api_get(path)

    # Pre-check Stage 1 basics before making network calls
    if type(repository) is str and repository != audit.CENTRAL_REPOSITORY and audit.LEGACY_REPO_RE.fullmatch(repository):
        _fail(
            audit.CPMA_LEGACY_ONLY_INPUT_REJECTED,
            f"legacy repository '{repository}' is rejected by central live audit",
        )
    _require(repository == audit.CENTRAL_REPOSITORY, audit.CPMA_INVALID_EVENT_CONTEXT, "repository must be pgextwin/build")
    _require(type(event) is dict, audit.CPMA_INVALID_EVENT_CONTEXT, "event payload must be a JSON object")
    after = event.get("after")
    before = event.get("before")
    _require(
        audit.is_sha40(before) and audit.is_sha40(after) and after == github_sha,
        audit.CPMA_INVALID_EVENT_CONTEXT,
        "invalid event before/after SHA",
    )

    prefix = f"repos/{audit.CENTRAL_REPOSITORY}/"
    branch = checked_get(prefix + "branches/main")
    commit = checked_get(prefix + f"commits/{after}")
    linked_pulls = checked_get(prefix + f"commits/{after}/pulls?per_page=100")
    _require(
        type(linked_pulls) is list
        and len(linked_pulls) == 1
        and type(linked_pulls[0]) is dict
        and audit.is_positive_int(linked_pulls[0].get("number")),
        audit.CPMA_PR_IDENTITY_MISMATCH,
        "push after commit must map to exactly one pull request",
    )
    pr_number = linked_pulls[0]["number"]
    pr = checked_get(prefix + f"pulls/{pr_number}")
    pr_files = checked_get(prefix + f"pulls/{pr_number}/files?per_page=100")

    head_sha = (pr.get("head") or {}).get("sha") if type(pr) is dict else None
    _require(audit.is_sha40(head_sha), audit.CPMA_PR_IDENTITY_MISMATCH, "PR head SHA is invalid")
    head_commit = checked_get(prefix + f"commits/{head_sha}")

    # Determine extension from PR head ref (enforcing central format before contents GET)
    head_ref = (pr.get("head") or {}).get("ref")
    if isinstance(head_ref, str):
        legacy = None
        try:
            legacy = candidate_branch.parse_branch(head_ref, allow_legacy=True, allow_central=False)
        except ValueError:
            legacy = None
        if legacy is not None and legacy.style == "legacy":
            _fail(
                audit.CPMA_LEGACY_ONLY_INPUT_REJECTED,
                f"legacy 2-segment candidate branch '{head_ref}' is forbidden",
            )
    if not audit.has_candidate_signal(pr):
        _fail(audit.CPMA_NOT_CENTRAL_CANDIDATE, "PR is not a central automatic candidate")
    try:
        parsed_branch = candidate_branch.parse_branch(head_ref, allow_legacy=False, allow_central=True)
    except ValueError as exc:
        raise audit.CentralPostmergeAuditError(
            audit.CPMA_NOT_CENTRAL_CANDIDATE, f"invalid central candidate branch '{head_ref}'"
        ) from exc
    extension = parsed_branch.extension

    # Fetch immutable manifest and metadata at pinned commit SHA (never ?ref=main)
    manifest_source = checked_get(prefix + f"contents/extensions/{extension}/extension.json?ref={after}")
    fleet_src = checked_get(prefix + f"contents/metadata/automation-fleet.json?ref={after}")
    pg_src = checked_get(prefix + f"contents/metadata/postgresql.json?ref={after}")
    admission_src = checked_get(prefix + f"contents/metadata/postgresql-admission.json?ref={after}")
    auth_src = checked_get(prefix + f"contents/metadata/local-candidate-authority.json?ref={after}")

    try:
        fleet_metadata = github_contents.decode_json_file(fleet_src, "metadata/automation-fleet.json")
        postgresql_metadata = github_contents.decode_json_file(pg_src, "metadata/postgresql.json")
        admission_metadata = github_contents.decode_json_file(admission_src, "metadata/postgresql-admission.json")
        local_auth_policy = github_contents.decode_json_file(auth_src, "metadata/local-candidate-authority.json")
    except (ValueError, TypeError) as exc:
        raise audit.CentralPostmergeAuditError(
            audit.CPMA_MANIFEST_INVALID, f"invalid immutable metadata Contents payload: {exc}"
        ) from exc

    # Fetch PR head checks & workflow runs
    head_check_runs = checked_get(prefix + f"commits/{head_sha}/check-runs?per_page=100")
    head_workflow_runs = checked_get(prefix + f"actions/runs?head_sha={head_sha}&per_page=100")

    # Parse origin marker to locate original fleet-upstream-watch schedule run
    try:
        origin_record = fleet_candidate_origin.parse_marker(pr.get("body"))
    except (fleet_candidate_origin.Denied, ValueError, TypeError) as exc:
        raise audit.CentralPostmergeAuditError(audit.CPMA_ORIGIN_DENIED, f"invalid origin marker: {exc}") from exc

    origin_run_id = origin_record.get("runId")
    origin_run_sha = origin_record.get("runSha")
    _require(
        audit.is_positive_int(origin_run_id) and audit.is_sha40(origin_run_sha),
        audit.CPMA_ORIGIN_DENIED,
        "origin marker missing valid runId or runSha",
    )

    origin_app = checked_get("apps/pgextwin-fleet-candidate")
    origin_run = checked_get(prefix + f"actions/runs/{origin_run_id}")
    origin_jobs = checked_get(prefix + f"actions/runs/{origin_run_id}/attempts/1/jobs?per_page=100")
    origin_artifacts = checked_get(prefix + f"actions/runs/{origin_run_id}/artifacts?per_page=100")
    origin_run_compare = None
    if origin_run_sha not in (before, after):
        origin_run_compare = checked_get(prefix + f"compare/{origin_run_sha}...{before}")

    return audit.verify_central_candidate_postmerge(
        repository=repository,
        event_name=event_name,
        ref=ref,
        github_sha=github_sha,
        audit_run_id=audit_run_id,
        run_attempt=run_attempt,
        event=event,
        branch=branch,
        commit=commit,
        linked_pulls=linked_pulls,
        pr=pr,
        pr_files=pr_files,
        head_commit=head_commit,
        manifest_source=manifest_source,
        fleet_metadata=fleet_metadata,
        postgresql_metadata=postgresql_metadata,
        admission_metadata=admission_metadata,
        head_check_runs=head_check_runs,
        head_workflow_runs=head_workflow_runs,
        origin_run=origin_run,
        origin_jobs=origin_jobs,
        origin_artifacts=origin_artifacts,
        origin_app=origin_app,
        origin_run_compare=origin_run_compare,
        local_auth_policy=local_auth_policy,
        expected_extension=expected_extension,
        expected_candidate_branch=expected_candidate_branch,
        expected_candidate_pr=expected_candidate_pr,
        expected_merge_sha=expected_merge_sha,
        reusable_workflow_sha=reusable_workflow_sha,
        today=today,
    )


def write_verified_output(result: dict, out_path: Path, github_output_path: Path | None = None) -> None:
    """Atomically validate and write verified JSON artifact; emit only extension= to GITHUB_OUTPUT."""
    validated = audit.validate_audit_artifact(result)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    rendered = json.dumps(validated, indent=2, sort_keys=False) + "\n"
    out_path.write_text(rendered, encoding="utf-8")
    if github_output_path is not None:
        with github_output_path.open("a", encoding="utf-8") as fh:
            fh.write(f"extension={validated['extension']}\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Live read-only central candidate postmerge audit runner")
    parser.add_argument("--out", required=True)
    parser.add_argument("--expected-extension", default=None)
    parser.add_argument("--expected-candidate-branch", default=None)
    parser.add_argument("--expected-candidate-pr", default=None)
    parser.add_argument("--expected-merge-sha", default=None)
    parser.add_argument("--github-output", default=None)
    args = parser.parse_args(argv)

    try:
        event_path = os.environ.get("GITHUB_EVENT_PATH", "")
        _require(bool(event_path) and Path(event_path).is_file(), audit.CPMA_INVALID_EVENT_CONTEXT, "GITHUB_EVENT_PATH missing")
        event = json.loads(Path(event_path).read_text(encoding="utf-8"))
        repository = os.environ.get("GITHUB_REPOSITORY", "")
        event_name = os.environ.get("GITHUB_EVENT_NAME", "")
        ref = os.environ.get("GITHUB_REF", "")
        github_sha = os.environ.get("GITHUB_SHA", "")
        run_id_raw = os.environ.get("GITHUB_RUN_ID", "")
        run_attempt_raw = os.environ.get("GITHUB_RUN_ATTEMPT", "")
        _require(run_id_raw.isdigit() and run_attempt_raw.isdigit(), audit.CPMA_INVALID_EVENT_CONTEXT, "invalid GITHUB_RUN_ID/ATTEMPT")
        reusable_sha = os.environ.get("REUSABLE_WORKFLOW_SHA") or github_sha

        exp_ext = args.expected_extension if args.expected_extension is not None else os.environ.get("EXPECTED_EXTENSION") or None
        exp_branch = args.expected_candidate_branch if args.expected_candidate_branch is not None else os.environ.get("EXPECTED_CANDIDATE_BRANCH") or None
        exp_pr = args.expected_candidate_pr if args.expected_candidate_pr is not None else os.environ.get("EXPECTED_CANDIDATE_PR") or None
        exp_sha = args.expected_merge_sha if args.expected_merge_sha is not None else os.environ.get("EXPECTED_MERGE_SHA") or None

        result = run_live_audit(
            repository=repository,
            event_name=event_name,
            ref=ref,
            github_sha=github_sha,
            audit_run_id=int(run_id_raw),
            run_attempt=int(run_attempt_raw),
            event=event,
            expected_extension=exp_ext,
            expected_candidate_branch=exp_branch,
            expected_candidate_pr=exp_pr,
            expected_merge_sha=exp_sha,
            reusable_workflow_sha=reusable_sha,
        )
        gh_out = args.github_output or os.environ.get("GITHUB_OUTPUT") or None
        write_verified_output(result, Path(args.out), Path(gh_out) if gh_out else None)
        return 0
    except audit.CentralPostmergeAuditError as exc:
        sys.stderr.write(f"{exc}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
