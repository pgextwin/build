#!/usr/bin/env python3
"""Step 6 route separation CLI and library for pgextwin/build (F21-12 / R4-06).

Provides:
  1. classify_push (--classify-push): strictly separates central automatic
     candidate merges from normal migration / infrastructure PRs, failing
     closed on any PR carrying candidate signals that violates candidate rules.
  2. verify_normal_migration_pr (--verify-normal-pr): verifies a normal PR
     via --merge 2-parent SHA, required check 'resolver' (App 15368), and
     selective CI green status without depending on automatic-postmerge-audit-readonly.yml.
  3. extract_merge_sha_from_artifact (--extract-merge-sha): extracts the 40-hex
     mainMergeSha exclusively from a schema-validated JSON artifact, rejecting
     boolean or boolean-like strings with CPMA_BOOLEAN_SHA_EVIDENCE_FORBIDDEN.
"""
from __future__ import annotations

import argparse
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
import local_auth_central  # noqa: E402

CENTRAL_REPOSITORY = audit.CENTRAL_REPOSITORY
REQUIRED_CHECK_CONTEXT = audit.REQUIRED_CHECK_CONTEXT
REQUIRED_CHECK_APP_ID = audit.REQUIRED_CHECK_APP_ID
BOOLEAN_STRINGS = frozenset({"true", "false", "0", "1", "yes", "no"})

ROUTE_ALLOWLIST = (
    re.compile(r"^branches/main\Z"),
    re.compile(r"^commits/[0-9a-f]{40}\Z"),
    re.compile(r"^commits/[0-9a-f]{40}/pulls\?per_page=100\Z"),
    re.compile(r"^pulls/[1-9][0-9]*\Z"),
    re.compile(r"^pulls/[1-9][0-9]*/files\?per_page=100\Z"),
    re.compile(r"^commits/[0-9a-f]{40}/check-runs\?per_page=100\Z"),
    re.compile(r"^actions/runs\?head_sha=[0-9a-f]{40}&per_page=100\Z"),
)


def _fail(code: str, message: str) -> None:
    raise audit.CentralPostmergeAuditError(code, message)


def _require(condition: bool, code: str, message: str) -> None:
    if not condition:
        _fail(code, message)


def _is_boolean_evidence(value: object) -> bool:
    if isinstance(value, bool):
        return True
    if isinstance(value, str) and value.strip().casefold() in BOOLEAN_STRINGS:
        return True
    return False


def github_get(repository: str, suffix: str) -> object:
    _require(
        repository == CENTRAL_REPOSITORY,
        audit.CPMA_GITHUB_READ_FAILED,
        f"only '{CENTRAL_REPOSITORY}' is allowed for central route GET",
    )
    _require(
        type(suffix) is str and any(pat.fullmatch(suffix) for pat in ROUTE_ALLOWLIST),
        audit.CPMA_GITHUB_READ_FAILED,
        f"GitHub REST GET path not allowlisted: {suffix}",
    )
    proc = subprocess.run(
        ["gh", "api", "--method", "GET", f"repos/{repository}/{suffix}"],
        capture_output=True,
        text=True,
        timeout=45,
        check=False,
    )
    _require(
        proc.returncode == 0 and len(proc.stdout) < 3 * 1024 * 1024,
        audit.CPMA_GITHUB_READ_FAILED,
        f"GitHub REST GET failed for {suffix}",
    )
    try:
        return json.loads(proc.stdout)
    except ValueError as exc:
        raise audit.CentralPostmergeAuditError(
            audit.CPMA_GITHUB_READ_FAILED, f"invalid JSON from GitHub REST GET {suffix}"
        ) from exc


def extract_merge_sha_from_artifact(artifact_or_value: object) -> str:
    """Extract 40-hex mainMergeSha strictly from a validated JSON audit artifact.

    Rejects booleans, boolean-like strings, or dicts masquerading with
    verified_signed_build_intent as SHA evidence.
    """
    if _is_boolean_evidence(artifact_or_value):
        _fail(
            audit.CPMA_BOOLEAN_SHA_EVIDENCE_FORBIDDEN,
            "boolean or boolean-like value cannot be used as merge SHA evidence",
        )
    _require(
        type(artifact_or_value) is dict,
        audit.CPMA_SCHEMA_VALIDATION_FAILED,
        "merge SHA evidence must be a central postmerge audit JSON artifact object",
    )
    if "verified_signed_build_intent" in artifact_or_value:
        _fail(
            audit.CPMA_BOOLEAN_SHA_EVIDENCE_FORBIDDEN,
            "verified_signed_build_intent boolean output is forbidden as SHA evidence",
        )
    sha_candidate = artifact_or_value.get("mainMergeSha")
    if _is_boolean_evidence(sha_candidate):
        _fail(
            audit.CPMA_BOOLEAN_SHA_EVIDENCE_FORBIDDEN,
            "mainMergeSha cannot be a boolean or boolean-like string",
        )
    validated = audit.validate_audit_artifact(artifact_or_value)
    return validated["mainMergeSha"]


def classify_push(
    *,
    repository: str,
    before: str,
    after: str,
    commit: dict,
    linked_pulls: list,
    pr: dict | None,
    pr_files: list | None,
    registered_extensions: frozenset[str] | None = None,
) -> dict:
    """Classify a main push into central_candidate_merge vs normal_migration_or_other_pr.

    Any PR carrying even one candidate signal (auto-candidate/* branch,
    candidate/origin HTML marker, or candidate bot author) MUST satisfy all
    central candidate invariants; otherwise fail closed rather than silently
    skipping as a normal PR.
    """
    if type(repository) is str and repository != CENTRAL_REPOSITORY and audit.LEGACY_REPO_RE.fullmatch(repository):
        _fail(
            audit.CPMA_LEGACY_ONLY_INPUT_REJECTED,
            f"legacy repository '{repository}' is rejected by central push classifier",
        )
    _require(repository == CENTRAL_REPOSITORY, audit.CPMA_INVALID_EVENT_CONTEXT, "repository must be pgextwin/build")
    _require(
        audit.is_sha40(before) and audit.is_sha40(after) and before != after,
        audit.CPMA_INVALID_EVENT_CONTEXT,
        "invalid before/after push SHAs",
    )
    _require(type(commit) is dict and commit.get("sha") == after, audit.CPMA_INVALID_MERGE_LINEAGE, "commit SHA mismatch")

    # Direct push or non-PR push without candidate signals -> normal route
    if type(linked_pulls) is list and len(linked_pulls) == 0 and pr is None:
        return {
            "route": "normal_migration_or_other_pr",
            "is_central_candidate": False,
            "extension": "",
            "candidate_id": "",
            "candidate_branch": "",
            "candidate_pr": "",
            "merge_sha": after,
        }

    _require(
        type(linked_pulls) is list and len(linked_pulls) == 1 and type(pr) is dict,
        audit.CPMA_PR_IDENTITY_MISMATCH,
        "unable to resolve unique PR for push commit",
    )

    if not audit.has_candidate_signal(pr):
        return {
            "route": "normal_migration_or_other_pr",
            "is_central_candidate": False,
            "extension": "",
            "candidate_id": "",
            "candidate_branch": "",
            "candidate_pr": "",
            "merge_sha": after,
        }

    # Candidate signal detected -> fail-closed enforcement (NEVER silently skip)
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
                f"legacy 2-segment candidate branch '{head_ref}' cannot enter central postmerge route",
            )

    try:
        parsed = candidate_branch.parse_branch(head_ref, allow_legacy=False, allow_central=True)
    except ValueError as exc:
        raise audit.CentralPostmergeAuditError(
            audit.CPMA_CANDIDATE_MARKER_MISMATCH,
            f"PR with candidate signal has invalid central candidate branch '{head_ref}'",
        ) from exc

    extension = parsed.extension
    candidate_id = parsed.candidate_id
    body = pr.get("body")
    _require(
        type(body) is str
        and body.count(audit.CANDIDATE_MARKER_PREFIX) == 1
        and audit.CANDIDATE_MARKER_RE.findall(body) == [candidate_id],
        audit.CPMA_CANDIDATE_MARKER_MISMATCH,
        "PR with candidate signal is missing or has mismatched pgextwin-candidate:v1 marker",
    )
    _require(
        audit.ORIGIN_MARKER_PREFIX in body,
        audit.CPMA_ORIGIN_DENIED,
        "PR with candidate signal is missing pgextwin-fleet-origin:v1 marker",
    )
    _require(
        (pr.get("user") or {}).get("login") == audit.CANDIDATE_BOT_LOGIN,
        audit.CPMA_ORIGIN_DENIED,
        "central candidate PR must be authored by pinned candidate bot",
    )

    if registered_extensions is None:
        fleet_doc = json.loads((audit.ROOT / "metadata" / "automation-fleet.json").read_text(encoding="utf-8"))
        registered_extensions = audit._registered_fleet_extensions(fleet_doc)

    commit_blob = audit._validate_single_manifest_change(
        commit.get("files"),
        extension=extension,
        registered_extensions=registered_extensions,
        label="commit.files",
    )
    pr_blob = audit._validate_single_manifest_change(
        pr_files,
        extension=extension,
        registered_extensions=registered_extensions,
        label="pr_files",
    )
    _require(
        commit_blob == pr_blob,
        audit.CPMA_MANIFEST_INVALID,
        "commit.files and pr_files manifest blob SHAs differ",
    )

    return {
        "route": "central_candidate_merge",
        "is_central_candidate": True,
        "extension": extension,
        "candidate_id": candidate_id,
        "candidate_branch": head_ref,
        "candidate_pr": str(pr["number"]),
        "merge_sha": after,
    }


def verify_normal_migration_pr(
    *,
    repository: str,
    merge_sha: object,
    pr: dict,
    commit: dict,
    branch: dict,
    check_runs: dict,
    router_result: dict,
    expected_extensions: list[str] | None = None,
    postmerge_reusable_input: object = None,
) -> dict:
    """Verify a normal migration or infrastructure PR under Step 6 Route A.

    Checks --merge 2-parent SHA, protected main 'resolver' (App 15368), and
    selective CI green status without depending on automatic-postmerge-audit-readonly.yml.
    """
    if _is_boolean_evidence(merge_sha) or _is_boolean_evidence(postmerge_reusable_input):
        _fail(
            audit.CPMA_BOOLEAN_SHA_EVIDENCE_FORBIDDEN,
            "boolean output (e.g. verified_signed_build_intent) cannot be passed as SHA evidence",
        )
    if type(postmerge_reusable_input) is dict and "verified_signed_build_intent" in postmerge_reusable_input:
        _fail(
            audit.CPMA_BOOLEAN_SHA_EVIDENCE_FORBIDDEN,
            "normal PR verification does not accept verified_signed_build_intent",
        )

    if type(repository) is str and repository != CENTRAL_REPOSITORY and audit.LEGACY_REPO_RE.fullmatch(repository):
        _fail(
            audit.CPMA_LEGACY_ONLY_INPUT_REJECTED,
            f"legacy repository '{repository}' is rejected by central normal PR verification",
        )
    _require(repository == CENTRAL_REPOSITORY, audit.CPMA_INVALID_EVENT_CONTEXT, "repository must be pgextwin/build")
    _require(audit.is_sha40(merge_sha), audit.CPMA_NORMAL_PR_NOT_MERGE_COMMIT, "merge_sha must be 40-hex")

    # Protected main & required check resolver (App 15368)
    _require(type(branch) is dict and branch.get("name") == "main" and branch.get("protected") is True,
             audit.CPMA_MAIN_NOT_PROTECTED, "main branch must be protected")
    checks_cfg = (((branch.get("protection") or {}).get("required_status_checks") or {}).get("checks"))
    _require(
        type(checks_cfg) is list
        and any(
            type(c) is dict
            and c.get("context") == REQUIRED_CHECK_CONTEXT
            and type(c.get("app_id")) is int
            and c.get("app_id") == REQUIRED_CHECK_APP_ID
            for c in checks_cfg
        ),
        audit.CPMA_MAIN_NOT_PROTECTED,
        "protected main must require 'resolver' (app_id 15368)",
    )

    # --merge 2-parent commit verification
    _require(
        type(pr) is dict
        and audit.is_positive_int(pr.get("number"))
        and pr.get("merged") is True
        and pr.get("state") == "closed"
        and pr.get("merge_commit_sha") == merge_sha,
        audit.CPMA_NORMAL_PR_NOT_MERGE_COMMIT,
        "PR must be closed and merged with matching merge_commit_sha",
    )
    pr_head_sha = (pr.get("head") or {}).get("sha")
    _require(audit.is_sha40(pr_head_sha), audit.CPMA_NORMAL_PR_NOT_MERGE_COMMIT, "PR head SHA is invalid")
    _require(type(commit) is dict and commit.get("sha") == merge_sha,
             audit.CPMA_NORMAL_PR_NOT_MERGE_COMMIT, "merge commit SHA mismatch")
    parents = commit.get("parents")
    _require(
        type(parents) is list
        and len(parents) == 2
        and all(type(p) is dict and audit.is_sha40(p.get("sha")) for p in parents)
        and parents[1]["sha"] == pr_head_sha,
        audit.CPMA_NORMAL_PR_NOT_MERGE_COMMIT,
        "normal PR must be merged via --merge (2 parents with second parent == pr.head.sha)",
    )
    main_parent_before_sha = parents[0]["sha"]

    # PR head required check 'resolver' (App 15368)
    runs = audit._inventory(check_runs, "check_runs", audit.CPMA_REQUIRED_CHECK_DENIED, "PR head check-runs")
    resolvers = [r for r in runs if r.get("name") == REQUIRED_CHECK_CONTEXT]
    _require(len(resolvers) == 1, audit.CPMA_REQUIRED_CHECK_DENIED, "unique 'resolver' check run required")
    res = resolvers[0]
    res_app = res.get("app") or {}
    res_suite = res.get("check_suite") or {}
    _require(
        audit.is_positive_int(res.get("id"))
        and audit.is_positive_int(res_suite.get("id"))
        and type(res_app.get("id")) is int
        and res_app.get("id") == REQUIRED_CHECK_APP_ID
        and res.get("status") == "completed"
        and res.get("conclusion") == "success",
        audit.CPMA_REQUIRED_CHECK_DENIED,
        "'resolver' check run must succeed under App 15368",
    )

    # Selective CI verification via ci-router.py output
    _require(type(router_result) is dict, audit.CPMA_REQUIRED_CHECK_DENIED, "router_result must be an object")
    _require(
        router_result.get("resolver_conclusion") == "success"
        and type(router_result.get("pending")) is int
        and router_result["pending"] == 0,
        audit.CPMA_REQUIRED_CHECK_DENIED,
        "ci-router result must have resolver_conclusion=='success' and pending==0",
    )
    launch_targets = router_result.get("launch_targets")
    _require(
        type(launch_targets) is list and all(type(t) is str and bool(t) for t in launch_targets),
        audit.CPMA_REQUIRED_CHECK_DENIED,
        "router_result.launch_targets must be a list of extension names",
    )
    if expected_extensions is not None:
        _require(
            set(expected_extensions).issubset(set(launch_targets)),
            audit.CPMA_REQUIRED_CHECK_DENIED,
            "expected_extensions are not covered by router_result.launch_targets",
        )

    selective_targets = router_result.get("targets", launch_targets)
    for ext in launch_targets:
        check_name = f"Selective extension CI ({ext})"
        matches = [r for r in runs if r.get("name") == check_name]
        leaf_matches = [
            r
            for r in runs
            if type(r.get("name")) is str and r["name"].startswith(check_name + " / ")
        ]
        _require(
            not (matches and leaf_matches),
            audit.CPMA_REQUIRED_CHECK_DENIED,
            f"mixed caller and leaf check runs for '{check_name}'",
        )
        if matches:
            _require(len(matches) == 1, audit.CPMA_REQUIRED_CHECK_DENIED, f"missing or duplicate '{check_name}'")
        else:
            # A matrix-expanded reusable-workflow call reports leaf check
            # runs ("<caller> / <job>") instead of one caller-level check
            # run; require the matrix-resolve job plus at least one build
            # leaf job in its place.
            matches = leaf_matches
            leaf_names = [r["name"] for r in matches]
            _require(
                bool(matches)
                and len(leaf_names) == len(set(leaf_names))
                and f"{check_name} / Resolve extension and PostgreSQL matrix" in leaf_names
                and len(leaf_names) >= 2,
                audit.CPMA_REQUIRED_CHECK_DENIED,
                f"missing or duplicate '{check_name}'",
            )
        for sel in matches:
            sel_app = sel.get("app") or {}
            _require(
                type(sel_app.get("id")) is int
                and sel_app.get("id") == REQUIRED_CHECK_APP_ID
                and sel.get("status") == "completed"
                and sel.get("conclusion") == "success",
                audit.CPMA_REQUIRED_CHECK_DENIED,
                f"'{check_name}' did not succeed",
            )

    return {
        "schemaVersion": 1,
        "route": "normal_migration_pr",
        "repository": CENTRAL_REPOSITORY,
        "prNumber": pr["number"],
        "mainMergeSha": merge_sha,
        "mainParentBeforeSha": main_parent_before_sha,
        "prHeadSha": pr_head_sha,
        "requiredCheck": {
            "context": REQUIRED_CHECK_CONTEXT,
            "checkRunId": res["id"],
            "checkSuiteId": res_suite["id"],
        },
        "selectiveCiTargets": list(selective_targets),
        "launchTargets": list(launch_targets),
        "dependsOnPostmergeReusable": False,
    }


def _run_classify_push_cli(args: argparse.Namespace) -> int:
    before = args.before or os.environ.get("BEFORE_SHA", "")
    after = args.after or os.environ.get("AFTER_SHA", "")
    repo = args.repository
    commit = github_get(repo, f"commits/{after}")
    linked = github_get(repo, f"commits/{after}/pulls?per_page=100")
    pr = None
    pr_files = None
    if type(linked) is list and len(linked) == 1 and type(linked[0]) is dict and audit.is_positive_int(linked[0].get("number")):
        num = linked[0]["number"]
        pr = github_get(repo, f"pulls/{num}")
        pr_files = github_get(repo, f"pulls/{num}/files?per_page=100")
    result = classify_push(
        repository=repo,
        before=before,
        after=after,
        commit=commit,
        linked_pulls=linked,
        pr=pr,
        pr_files=pr_files,
    )
    if args.format == "github":
        lines = [
            f"route={result['route']}",
            f"is_central_candidate={'true' if result['is_central_candidate'] else 'false'}",
            f"extension={result['extension']}",
            f"candidate_id={result['candidate_id']}",
            f"candidate_branch={result['candidate_branch']}",
            f"candidate_pr={result['candidate_pr']}",
            f"merge_sha={result['merge_sha']}",
        ]
        sys.stdout.write("\n".join(lines) + "\n")
    else:
        sys.stdout.write(json.dumps(result, indent=2, sort_keys=True) + "\n")
    return 0


def _run_verify_normal_pr_cli(args: argparse.Namespace) -> int:
    repo = args.repository
    merge_sha = args.merge_sha
    router_result = json.loads(Path(args.router_json).read_text(encoding="utf-8"))
    branch = github_get(repo, "branches/main")
    commit = github_get(repo, f"commits/{merge_sha}")
    linked = github_get(repo, f"commits/{merge_sha}/pulls?per_page=100")
    _require(
        type(linked) is list and len(linked) == 1 and type(linked[0]) is dict and audit.is_positive_int(linked[0].get("number")),
        audit.CPMA_PR_IDENTITY_MISMATCH,
        "merge commit must map to exactly one PR",
    )
    pr = github_get(repo, f"pulls/{linked[0]['number']}")
    head_sha = (pr.get("head") or {}).get("sha")
    _require(audit.is_sha40(head_sha), audit.CPMA_NORMAL_PR_NOT_MERGE_COMMIT, "invalid PR head SHA")
    check_runs = github_get(repo, f"commits/{head_sha}/check-runs?per_page=100")
    result = verify_normal_migration_pr(
        repository=repo,
        merge_sha=merge_sha,
        pr=pr,
        commit=commit,
        branch=branch,
        check_runs=check_runs,
        router_result=router_result,
        expected_extensions=args.expected_extension or None,
    )
    rendered = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return 0


def _run_extract_merge_sha_cli(args: argparse.Namespace) -> int:
    raw = json.loads(Path(args.artifact_json).read_text(encoding="utf-8"))
    sha = extract_merge_sha_from_artifact(raw)
    sys.stdout.write(sha + "\n")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Step 6 central postmerge route separation CLI")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--classify-push", action="store_true")
    mode.add_argument("--verify-normal-pr", action="store_true")
    mode.add_argument("--extract-merge-sha", action="store_true")

    parser.add_argument("--repository", default=CENTRAL_REPOSITORY)
    parser.add_argument("--before", default="")
    parser.add_argument("--after", default="")
    parser.add_argument("--format", choices=("json", "github"), default="json")
    parser.add_argument("--merge-sha", default="")
    parser.add_argument("--router-json", default="")
    parser.add_argument("--out", default="")
    parser.add_argument("--expected-extension", action="append", default=[])
    parser.add_argument("--artifact-json", default="")

    args = parser.parse_args(argv)
    try:
        if args.classify_push:
            return _run_classify_push_cli(args)
        if args.verify_normal_pr:
            return _run_verify_normal_pr_cli(args)
        return _run_extract_merge_sha_cli(args)
    except audit.CentralPostmergeAuditError as exc:
        sys.stderr.write(f"{exc}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
