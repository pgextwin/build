#!/usr/bin/env python3
"""Pure read-only central automatic-candidate postmerge audit verifier (F21-12 / R4-06).

Evaluates 10 short-circuit stages with deterministic CPMA_* error codes.
Never performs network writes, never authorizes signing or publication, and
never treats boolean workflow outputs as merge-SHA evidence.
"""
from __future__ import annotations

from datetime import date, datetime, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = Path(__file__).resolve().parent
SCHEMA_PATH = ROOT / "schema" / "central-postmerge-candidate-audit.schema.json"

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))


def _load_script(module_name: str, filename: str):
    spec = importlib.util.spec_from_file_location(module_name, SCRIPTS_DIR / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


import candidate_branch  # noqa: E402
import fleet_candidate_origin  # noqa: E402
import github_contents  # noqa: E402
import local_auth_central  # noqa: E402

candidate_merge_identity = _load_script("candidate_merge_identity", "candidate-merge-identity.py")
central_extension = _load_script("central_extension", "central-extension.py")

CENTRAL_REPOSITORY = "pgextwin/build"
CALLER_WORKFLOW_PATH = ".github/workflows/central-postmerge-candidate-audit.yml"
REUSABLE_WORKFLOW_PATH = ".github/workflows/automatic-postmerge-audit-readonly.yml"
VALIDATE_WORKFLOW_PATH = ".github/workflows/validate.yml"
REQUIRED_CHECK_CONTEXT = "resolver"
REQUIRED_CHECK_APP_ID = 15368
LEGACY_CHECK_CONTEXT = "Windows required summary"
LEGACY_MANIFEST_PATH = "config/extension.json"

SHA40_RE = re.compile(r"^[0-9a-f]{40}\Z")
HEX20_RE = re.compile(r"^[0-9a-f]{20}\Z")
LEGACY_REPO_RE = re.compile(r"^pgextwin/[a-z][a-z0-9_]*\Z")
CANDIDATE_MARKER_RE = re.compile(r"<!-- pgextwin-candidate:v1:([0-9a-f]{20}) -->")
CANDIDATE_MARKER_PREFIX = "<!-- pgextwin-candidate:v1:"
ORIGIN_MARKER_PREFIX = fleet_candidate_origin.MARKER
CANDIDATE_BOT_LOGIN = fleet_candidate_origin.BOT
LEGACY_BOT_LOGIN = fleet_candidate_origin.LEGACY
NONPUBLISHING_FIELDS = (
    "signedArtifactsVerified",
    "publishableReceipt",
    "publicationAuthorized",
    "automaticReleaseEnabled",
)

# Deterministic CPMA_* error codes
CPMA_NOT_CENTRAL_CANDIDATE = "CPMA_NOT_CENTRAL_CANDIDATE"
CPMA_LEGACY_ONLY_INPUT_REJECTED = "CPMA_LEGACY_ONLY_INPUT_REJECTED"
CPMA_BOOLEAN_SHA_EVIDENCE_FORBIDDEN = "CPMA_BOOLEAN_SHA_EVIDENCE_FORBIDDEN"
CPMA_CROSS_EXTENSION_PATH = "CPMA_CROSS_EXTENSION_PATH"
CPMA_NON_MANIFEST_CHANGE = "CPMA_NON_MANIFEST_CHANGE"
CPMA_LOCAL_AUTH_SCOPE_DENIED = "CPMA_LOCAL_AUTH_SCOPE_DENIED"
CPMA_INVALID_EVENT_CONTEXT = "CPMA_INVALID_EVENT_CONTEXT"
CPMA_MAIN_NOT_PROTECTED = "CPMA_MAIN_NOT_PROTECTED"
CPMA_UNAUTHORIZED_MERGE_ACTOR = "CPMA_UNAUTHORIZED_MERGE_ACTOR"
CPMA_PR_IDENTITY_MISMATCH = "CPMA_PR_IDENTITY_MISMATCH"
CPMA_INVALID_MERGE_LINEAGE = "CPMA_INVALID_MERGE_LINEAGE"
CPMA_CANDIDATE_MARKER_MISMATCH = "CPMA_CANDIDATE_MARKER_MISMATCH"
CPMA_CALLER_INPUT_MISMATCH = "CPMA_CALLER_INPUT_MISMATCH"
CPMA_MANIFEST_INVALID = "CPMA_MANIFEST_INVALID"
CPMA_ORIGIN_DENIED = "CPMA_ORIGIN_DENIED"
CPMA_REQUIRED_CHECK_DENIED = "CPMA_REQUIRED_CHECK_DENIED"
CPMA_NONPUBLISHING_VIOLATION = "CPMA_NONPUBLISHING_VIOLATION"
CPMA_NORMAL_PR_NOT_MERGE_COMMIT = "CPMA_NORMAL_PR_NOT_MERGE_COMMIT"
CPMA_SCHEMA_VALIDATION_FAILED = "CPMA_SCHEMA_VALIDATION_FAILED"
CPMA_GITHUB_READ_FAILED = "CPMA_GITHUB_READ_FAILED"


class CentralPostmergeAuditError(ValueError):
    """Fail-closed audit denial carrying a deterministic CPMA_* code."""

    def __init__(self, code: str, message: str):
        self.code = code
        self.detail = message
        super().__init__(f"{code}: {message}")


def _fail(code: str, message: str) -> None:
    raise CentralPostmergeAuditError(code, message)


def _require(condition: bool, code: str, message: str) -> None:
    if not condition:
        _fail(code, message)


def is_sha40(value: object) -> bool:
    return type(value) is str and SHA40_RE.fullmatch(value) is not None


def is_positive_int(value: object) -> bool:
    return type(value) is int and value > 0


def has_candidate_signal(pr: dict) -> bool:
    """Return True if PR carries any candidate branch, marker, or bot signal."""
    if type(pr) is not dict:
        return False
    head_ref = (pr.get("head") or {}).get("ref")
    if isinstance(head_ref, str) and head_ref.casefold().startswith("auto-candidate/"):
        return True
    body = pr.get("body")
    if isinstance(body, str) and (
        CANDIDATE_MARKER_PREFIX in body or ORIGIN_MARKER_PREFIX in body
    ):
        return True
    login = (pr.get("user") or {}).get("login")
    if isinstance(login, str) and login in (CANDIDATE_BOT_LOGIN, LEGACY_BOT_LOGIN):
        return True
    return False


def load_audit_schema_validator(schema_path: Path = SCHEMA_PATH) -> Draft202012Validator:
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def validate_audit_artifact(record: object, schema_path: Path = SCHEMA_PATH) -> dict:
    """Validate an audit artifact strictly against Draft 2020-12 schema and nonpublishing rules."""
    _require(type(record) is dict, CPMA_SCHEMA_VALIDATION_FAILED, "audit artifact must be a JSON object")

    for field in NONPUBLISHING_FIELDS:
        if field in record and record[field] is not False:
            _fail(CPMA_NONPUBLISHING_VIOLATION, f"{field} must be strictly false")

    if "booleanOutputNotShaEvidence" in record and record["booleanOutputNotShaEvidence"] is not True:
        _fail(
            CPMA_BOOLEAN_SHA_EVIDENCE_FORBIDDEN,
            "booleanOutputNotShaEvidence must be strictly true",
        )
    if "evidenceShaSource" in record and record["evidenceShaSource"] != "json_artifact_only":
        _fail(
            CPMA_BOOLEAN_SHA_EVIDENCE_FORBIDDEN,
            "evidenceShaSource must be 'json_artifact_only'",
        )

    # Guard strict int vs bool/float before Draft 2020-12 validation
    for int_field in ("schemaVersion", "mergeCommitParentCount", "candidatePr", "auditRunId", "auditRunAttempt"):
        if int_field in record and type(record[int_field]) is not int:
            _fail(CPMA_SCHEMA_VALIDATION_FAILED, f"{int_field} must be a strict integer")

    validator = load_audit_schema_validator(schema_path)
    errors = sorted(validator.iter_errors(record), key=lambda err: list(err.path))
    if errors:
        first = errors[0]
        loc = ".".join(str(p) for p in first.path) or "<root>"
        _fail(CPMA_SCHEMA_VALIDATION_FAILED, f"{loc}: {first.message}")

    # Cross-field consistency
    ext = record["extension"]
    _require(
        record["manifestPath"] == f"extensions/{ext}/extension.json",
        CPMA_SCHEMA_VALIDATION_FAILED,
        "manifestPath does not match extension",
    )
    _require(
        record["candidateBranch"] == f"auto-candidate/{ext}/{record['candidateId']}",
        CPMA_SCHEMA_VALIDATION_FAILED,
        "candidateBranch does not match extension and candidateId",
    )
    _require(
        record["mergeCommitParents"] == [record["mainParentBeforeSha"], record["candidateHeadSha"]],
        CPMA_SCHEMA_VALIDATION_FAILED,
        "mergeCommitParents must equal [mainParentBeforeSha, candidateHeadSha]",
    )
    return record


def _check_branch_protection(branch: object, expected_head_sha: str) -> None:
    _require(type(branch) is dict, CPMA_MAIN_NOT_PROTECTED, "main branch payload is invalid")
    _require(branch.get("name") == "main", CPMA_MAIN_NOT_PROTECTED, "branch is not main")
    _require(branch.get("protected") is True, CPMA_MAIN_NOT_PROTECTED, "main branch is not protected")
    _require(
        (branch.get("commit") or {}).get("sha") == expected_head_sha,
        CPMA_MAIN_NOT_PROTECTED,
        "protected main HEAD does not match push after SHA",
    )
    protection = branch.get("protection")
    rsc = protection.get("required_status_checks") if type(protection) is dict else None
    checks = rsc.get("checks") if type(rsc) is dict else None
    _require(type(checks) is list, CPMA_MAIN_NOT_PROTECTED, "required_status_checks.checks missing")

    has_resolver = any(
        type(item) is dict
        and item.get("context") == REQUIRED_CHECK_CONTEXT
        and type(item.get("app_id")) is int
        and item.get("app_id") == REQUIRED_CHECK_APP_ID
        for item in checks
    )
    has_legacy = any(
        type(item) is dict and item.get("context") == LEGACY_CHECK_CONTEXT
        for item in checks
    )
    if not has_resolver and has_legacy:
        _fail(
            CPMA_LEGACY_ONLY_INPUT_REJECTED,
            "legacy required status check 'Windows required summary' is not valid for central pgextwin/build",
        )
    _require(
        has_resolver,
        CPMA_MAIN_NOT_PROTECTED,
        "protected main must require status check 'resolver' (app_id 15368)",
    )


def _registered_fleet_extensions(fleet_metadata: object) -> frozenset[str]:
    _require(
        type(fleet_metadata) is dict and type(fleet_metadata.get("entries")) is list,
        CPMA_MANIFEST_INVALID,
        "automation-fleet.json metadata is malformed",
    )
    names = set()
    for row in fleet_metadata["entries"]:
        if (
            type(row) is dict
            and type(row.get("repository")) is str
            and row["repository"].startswith("pgextwin/")
            and row.get("mode") == "BUILD"
            and row.get("candidateEnabled") is True
        ):
            ext = row["repository"].split("/", 1)[1]
            if ext and ext != "build":
                names.add(ext)
    return frozenset(names)


def _normalize_changes_for_local_auth(file_list: object, label: str) -> list[dict]:
    _require(type(file_list) is list and len(file_list) > 0, CPMA_NON_MANIFEST_CHANGE, f"{label} is empty or invalid")
    normalized = []
    for entry in file_list:
        _require(type(entry) is dict, CPMA_NON_MANIFEST_CHANGE, f"{label} contains non-object entry")
        filename = entry.get("filename")
        status = entry.get("status")
        _require(
            type(filename) is str and bool(filename) and type(status) is str and bool(status),
            CPMA_NON_MANIFEST_CHANGE,
            f"{label} entry missing filename or status",
        )
        item = {"filename": filename, "status": status}
        if "previous_filename" in entry and entry["previous_filename"] is not None:
            item["previous_filename"] = entry["previous_filename"]
        normalized.append(item)
    return normalized


def _validate_single_manifest_change(
    file_list: object,
    *,
    extension: str,
    registered_extensions: frozenset[str],
    label: str,
) -> str:
    changes = _normalize_changes_for_local_auth(file_list, label)

    # First check legacy config/extension.json explicitly
    for item in changes:
        paths_to_check = [item["filename"]]
        if "previous_filename" in item:
            paths_to_check.append(item["previous_filename"])
        for path in paths_to_check:
            if path == LEGACY_MANIFEST_PATH:
                _fail(
                    CPMA_LEGACY_ONLY_INPUT_REJECTED,
                    f"{label} references legacy manifest path '{LEGACY_MANIFEST_PATH}'",
                )

    # Check cross-extension path intrusion (CB70-03) explicitly before generic denials
    for item in changes:
        paths_to_check = [item["filename"]]
        if "previous_filename" in item:
            paths_to_check.append(item["previous_filename"])
        for path in paths_to_check:
            parts = path.split("/")
            if len(parts) >= 2 and parts[0] == "extensions" and parts[1] != extension:
                _fail(
                    CPMA_CROSS_EXTENSION_PATH,
                    f"{label} touches foreign extension path '{path}' (expected '{extension}')",
                )

    # Delegate P1..P7 & candidate_manifest scope rules to local_auth_central single source of truth
    try:
        local_auth_central.evaluate_central_changes(
            changes,
            extension=extension,
            registered_extensions=registered_extensions,
            scope_mode="candidate_manifest",
        )
    except local_auth_central.TicketRejected as exc:
        reason = str(exc)
        if reason in ("PATH_CLASS_P2_DENIED", "CROSS_EXTENSION_DENIED"):
            _fail(CPMA_CROSS_EXTENSION_PATH, f"{label}: {reason}")
        if reason.startswith("PATH_CLASS_") or reason == "INVALID_PATH":
            _fail(CPMA_LOCAL_AUTH_SCOPE_DENIED, f"{label}: {reason}")
        _fail(CPMA_NON_MANIFEST_CHANGE, f"{label}: {reason}")

    # Strict single modified manifest file with 40-hex blob sha
    _require(len(file_list) == 1, CPMA_NON_MANIFEST_CHANGE, f"{label} must contain exactly 1 file")
    entry = file_list[0]
    expected_path = f"extensions/{extension}/extension.json"
    _require(
        entry.get("filename") == expected_path
        and entry.get("status") == "modified"
        and "previous_filename" not in entry,
        CPMA_NON_MANIFEST_CHANGE,
        f"{label} must modify only {expected_path}",
    )
    blob_sha = entry.get("sha")
    _require(is_sha40(blob_sha), CPMA_MANIFEST_INVALID, f"{label} manifest blob SHA is invalid")
    return blob_sha


def _compute_majors_and_pins(
    manifest: dict,
    *,
    extension: str,
    postgresql_metadata: object,
    admission_metadata: object,
    today: date,
) -> tuple[list[int], list[dict]]:
    _require(
        type(postgresql_metadata) is dict and type(postgresql_metadata.get("postgresql")) is list,
        CPMA_MANIFEST_INVALID,
        "postgresql.json metadata is malformed",
    )
    _require(
        type(admission_metadata) is dict
        and type(admission_metadata.get("defaultMajors")) is list
        and type(admission_metadata.get("pg19OptIn")) is list,
        CPMA_MANIFEST_INVALID,
        "postgresql-admission.json metadata is malformed",
    )

    known_majors: dict[int, date] = {}
    for row in postgresql_metadata["postgresql"]:
        _require(
            type(row) is dict and is_positive_int(row.get("major")) and type(row.get("eol")) is str,
            CPMA_MANIFEST_INVALID,
            "invalid entry in postgresql.json",
        )
        try:
            eol_date = date.fromisoformat(row["eol"])
        except ValueError as exc:
            raise CentralPostmergeAuditError(CPMA_MANIFEST_INVALID, "invalid EOL date in postgresql.json") from exc
        known_majors[row["major"]] = eol_date

    admitted_majors = {
        m for m in admission_metadata["defaultMajors"] if is_positive_int(m)
    }
    if extension in admission_metadata["pg19OptIn"]:
        admitted_majors.add(19)

    declared_majors = manifest["postgresql"]["majors"]
    for major in declared_majors:
        _require(
            major in known_majors and major in admitted_majors,
            CPMA_MANIFEST_INVALID,
            f"declared PostgreSQL major {major} is not admitted for {extension}",
        )

    maintained = sorted(
        major for major in declared_majors if known_majors[major] >= today
    )
    _require(bool(maintained), CPMA_MANIFEST_INVALID, "no non-EOL maintained PostgreSQL majors remain")

    upstream = manifest["upstream"]
    per_pg = upstream.get("perPostgresql")
    pins = []
    for major in maintained:
        if per_pg is not None:
            entry = per_pg.get(str(major))
            _require(type(entry) is dict, CPMA_MANIFEST_INVALID, f"missing upstream.perPostgresql pin for PG {major}")
        else:
            entry = upstream
        _require(
            type(entry.get("ref")) is str
            and bool(entry["ref"])
            and type(entry.get("version")) is str
            and bool(entry["version"])
            and is_sha40(entry.get("commit")),
            CPMA_MANIFEST_INVALID,
            f"invalid upstream pin for PG {major}",
        )
        pins.append(
            {
                "major": major,
                "ref": entry["ref"],
                "version": entry["version"],
                "commit": entry["commit"],
            }
        )
    return maintained, pins


def _inventory(doc: object, field: str, code: str, label: str) -> list[dict]:
    _require(
        type(doc) is dict
        and type(doc.get("total_count")) is int
        and 0 <= doc["total_count"] < 100
        and type(doc.get(field)) is list
        and len(doc[field]) == doc["total_count"]
        and all(type(row) is dict for row in doc[field]),
        code,
        f"incomplete or malformed {label}",
    )
    return doc[field]


def _verify_central_origin(
    *,
    pr: dict,
    extension: str,
    candidate_id: str,
    branch: str,
    before: str,
    head_sha: str,
    manifest_blob_sha: str,
    manifest: dict,
    origin_app: object,
    origin_run: object,
    origin_jobs: object,
    origin_artifacts: object,
    origin_run_compare: object,
) -> dict:
    app_cfg = fleet_candidate_origin.APP
    _require(
        fleet_candidate_origin.app_identity(pr.get("user") or {}),
        CPMA_ORIGIN_DENIED,
        "candidate PR author does not match pinned candidate App bot",
    )
    via_app = pr.get("performed_via_github_app")
    _require(
        via_app is None or (type(via_app) is dict and via_app.get("id") == app_cfg["appId"]),
        CPMA_ORIGIN_DENIED,
        "PR performed_via_github_app does not match pinned candidate App",
    )

    if origin_app is not None:
        _require(
            type(origin_app) is dict
            and origin_app.get("id") == app_cfg["appId"]
            and origin_app.get("slug") == app_cfg["slug"]
            and (origin_app.get("owner") or {}).get("login") == "pgextwin",
            CPMA_ORIGIN_DENIED,
            "GitHub App metadata does not match pinned candidate App",
        )

    try:
        record = fleet_candidate_origin.parse_marker(pr.get("body"))
    except (fleet_candidate_origin.Denied, ValueError, TypeError) as exc:
        raise CentralPostmergeAuditError(CPMA_ORIGIN_DENIED, f"invalid origin marker: {exc}") from exc

    decision = record.get("decision")
    _require(type(decision) is dict, CPMA_ORIGIN_DENIED, "origin marker missing decision")
    _require(
        record.get("schemaVersion") == 1
        and record.get("repository") == CENTRAL_REPOSITORY
        and record.get("repositoryId") == app_cfg["buildRepositoryId"]
        and record.get("appId") == app_cfg["appId"]
        and record.get("botUserId") == app_cfg["botUserId"]
        and record.get("baseSha") == before
        and record.get("headSha") == head_sha
        and record.get("manifestBlob") == manifest_blob_sha
        and is_positive_int(record.get("runId"))
        and type(record.get("runAttempt")) is int
        and record["runAttempt"] == 1
        and is_sha40(record.get("runSha"))
        and is_positive_int(record.get("decisionArtifactId")),
        CPMA_ORIGIN_DENIED,
        "origin marker fields do not bind exact central candidate PR and commit",
    )
    _require(
        decision.get("schemaVersion") == 1
        and decision.get("status") == "candidate"
        and decision.get("extension") == extension
        and decision.get("candidateId") == candidate_id
        and decision.get("branch") == branch
        and decision.get("firstRelease") is not True
        and decision.get("repository") == manifest["upstream"]["repository"],
        CPMA_ORIGIN_DENIED,
        "origin decision does not match central candidate extension, branch, or upstream repository",
    )

    run_id = record["runId"]
    run_sha = record["runSha"]
    decision_artifact_id = record["decisionArtifactId"]
    repo_id = app_cfg["buildRepositoryId"]

    _require(
        type(origin_run) is dict
        and origin_run.get("id") == run_id
        and origin_run.get("event") == "schedule"
        and origin_run.get("path") == fleet_candidate_origin.WATCH
        and origin_run.get("head_branch") == "main"
        and origin_run.get("head_sha") == run_sha
        and origin_run.get("run_attempt") == 1
        and origin_run.get("status") == "completed"
        and origin_run.get("conclusion") == "success"
        and all(
            (origin_run.get(k) or {}).get("id") == repo_id
            and (origin_run.get(k) or {}).get("full_name") == CENTRAL_REPOSITORY
            for k in ("repository", "head_repository")
        ),
        CPMA_ORIGIN_DENIED,
        "original fleet-upstream-watch schedule run is missing or did not succeed",
    )

    if run_sha not in (before, head_sha) and origin_run_compare is not None:
        _require(
            type(origin_run_compare) is dict
            and origin_run_compare.get("status") == "ahead"
            and (origin_run_compare.get("merge_base_commit") or {}).get("sha") == run_sha,
            CPMA_ORIGIN_DENIED,
            "original fleet-upstream-watch run SHA is outside protected main history",
        )

    jobs = _inventory(origin_jobs, "jobs", CPMA_ORIGIN_DENIED, "origin run jobs")
    scans = [j for j in jobs if j.get("name") == "readonly-fleet"]
    writer_suffix = f"Bind fleet candidate {extension}"
    writers = [
        j for j in jobs
        if (j.get("name") == writer_suffix or (j.get("name") or "").endswith(" / " + writer_suffix))
    ]
    _require(len(scans) == 1 and len(writers) == 1, CPMA_ORIGIN_DENIED, "origin scan or writer job missing/ambiguous")
    scan, writer = scans[0], writers[0]
    for job in (scan, writer):
        _require(
            job.get("run_id") == run_id
            and job.get("run_attempt") == 1
            and job.get("head_sha") == run_sha
            and job.get("status") == "completed"
            and job.get("conclusion") == "success",
            CPMA_ORIGIN_DENIED,
            "origin scan or writer job did not succeed",
        )
    uploads = [
        s for s in (writer.get("steps") or [])
        if type(s) is dict and s.get("name") == fleet_candidate_origin.UPLOAD_STEP
    ]
    _require(
        len(uploads) == 1
        and uploads[0].get("status") == "completed"
        and uploads[0].get("conclusion") == "success",
        CPMA_ORIGIN_DENIED,
        "origin writer did not complete origin artifact upload step",
    )

    artifacts = _inventory(origin_artifacts, "artifacts", CPMA_ORIGIN_DENIED, "origin run artifacts")
    decision_matches = [a for a in artifacts if a.get("name") == f"candidate-decision-{extension}"]
    expected_origin_name = (
        "candidate-origin-build-"
        + hashlib.sha256(fleet_candidate_origin.proof_bytes(record, pr["number"])).hexdigest()
    )
    origin_matches = [a for a in artifacts if a.get("name") == expected_origin_name]
    _require(
        len(decision_matches) == 1
        and decision_matches[0].get("id") == decision_artifact_id
        and len(origin_matches) == 1,
        CPMA_ORIGIN_DENIED,
        "candidate-decision or candidate-origin-build artifact missing, ambiguous, or mismatched",
    )
    decision_art, origin_art = decision_matches[0], origin_matches[0]
    for art in (decision_art, origin_art):
        wf = art.get("workflow_run") or {}
        _require(
            is_positive_int(art.get("id"))
            and art.get("expired") is False
            and type(art.get("digest")) is str
            and re.fullmatch(r"sha256:[0-9a-f]{64}", art["digest"]) is not None
            and is_positive_int(art.get("size_in_bytes"))
            and art["size_in_bytes"] <= 262144
            and wf.get("id") == run_id
            and wf.get("repository_id") == repo_id
            and wf.get("head_repository_id") == repo_id
            and wf.get("head_branch") == "main"
            and wf.get("head_sha") == run_sha,
            CPMA_ORIGIN_DENIED,
            "origin or decision artifact is expired or unbound to original schedule run",
        )

    return {
        "repository": CENTRAL_REPOSITORY,
        "runId": run_id,
        "runAttempt": 1,
        "runSha": run_sha,
        "decisionArtifactId": decision_artifact_id,
        "originArtifactId": origin_art["id"],
    }


def _verify_required_checks(
    *,
    extension: str,
    head_sha: str,
    head_check_runs: object,
    head_workflow_runs: object,
) -> dict:
    runs = _inventory(head_check_runs, "check_runs", CPMA_REQUIRED_CHECK_DENIED, "PR head check-runs")
    resolvers = [r for r in runs if r.get("name") == REQUIRED_CHECK_CONTEXT]
    _require(len(resolvers) == 1, CPMA_REQUIRED_CHECK_DENIED, "unique 'resolver' check run required on PR head")
    res = resolvers[0]
    res_app = res.get("app") or {}
    res_suite = res.get("check_suite") or {}
    _require(
        is_positive_int(res.get("id"))
        and is_positive_int(res_suite.get("id"))
        and type(res_app.get("id")) is int
        and res_app.get("id") == REQUIRED_CHECK_APP_ID
        and res.get("status") == "completed"
        and res.get("conclusion") == "success",
        CPMA_REQUIRED_CHECK_DENIED,
        "PR head 'resolver' check run did not succeed under GitHub Actions App 15368",
    )

    wf_runs = _inventory(head_workflow_runs, "workflow_runs", CPMA_REQUIRED_CHECK_DENIED, "PR head workflow runs")
    validates = [
        w for w in wf_runs
        if w.get("path") == VALIDATE_WORKFLOW_PATH
        and w.get("event") == "pull_request"
        and w.get("head_sha") == head_sha
        and w.get("check_suite_id") == res_suite["id"]
    ]
    _require(len(validates) == 1, CPMA_REQUIRED_CHECK_DENIED, "unique validate.yml PR workflow run not found")
    val_run = validates[0]
    _require(
        is_positive_int(val_run.get("id"))
        and val_run.get("status") == "completed"
        and val_run.get("conclusion") == "success",
        CPMA_REQUIRED_CHECK_DENIED,
        "validate.yml PR workflow run did not succeed",
    )

    selective_name = f"Selective extension CI ({extension})"
    selective_runs = [r for r in runs if r.get("name") == selective_name]
    leaf_runs = [
        r
        for r in runs
        if type(r.get("name")) is str and r["name"].startswith(selective_name + " / ")
    ]
    _require(
        not (selective_runs and leaf_runs),
        CPMA_REQUIRED_CHECK_DENIED,
        f"mixed caller and leaf check runs for '{selective_name}'",
    )
    _require(len(selective_runs) <= 1, CPMA_REQUIRED_CHECK_DENIED, f"duplicate check run '{selective_name}'")
    if selective_runs:
        sel = selective_runs[0]
        sel_app = sel.get("app") or {}
        _require(
            type(sel_app.get("id")) is int
            and sel_app.get("id") == REQUIRED_CHECK_APP_ID
            and sel.get("status") == "completed"
            and sel.get("conclusion") in ("success", "skipped"),
            CPMA_REQUIRED_CHECK_DENIED,
            f"'{selective_name}' did not succeed or skip cleanly",
        )
        selective_conclusion = sel["conclusion"]
    elif leaf_runs:
        # A matrix-expanded reusable-workflow call reports leaf check runs
        # ("<caller> / <job>") instead of one caller-level check run;
        # require the matrix-resolve job plus at least one build leaf job,
        # no duplicate leaf names, and every leaf run succeeded under App 15368.
        leaf_names = [r["name"] for r in leaf_runs]
        _require(
            len(leaf_names) == len(set(leaf_names))
            and f"{selective_name} / Resolve extension and PostgreSQL matrix" in leaf_names
            and len(leaf_names) >= 2,
            CPMA_REQUIRED_CHECK_DENIED,
            f"incomplete or duplicate leaf check runs for '{selective_name}'",
        )
        for sel in leaf_runs:
            sel_app = sel.get("app") or {}
            _require(
                type(sel_app.get("id")) is int
                and sel_app.get("id") == REQUIRED_CHECK_APP_ID
                and sel.get("status") == "completed"
                and sel.get("conclusion") == "success",
                CPMA_REQUIRED_CHECK_DENIED,
                f"'{selective_name}' leaf check run did not succeed",
            )
        selective_conclusion = "success"
    else:
        selective_conclusion = "skipped"

    return {
        "context": REQUIRED_CHECK_CONTEXT,
        "appId": REQUIRED_CHECK_APP_ID,
        "checkRunId": res["id"],
        "checkSuiteId": res_suite["id"],
        "validateRunId": val_run["id"],
        "selectiveCiConclusion": selective_conclusion,
    }


def verify_central_candidate_postmerge(
    *,
    repository: str,
    event_name: str,
    ref: str,
    github_sha: str,
    audit_run_id: int,
    run_attempt: int,
    event: dict,
    branch: dict,
    commit: dict,
    linked_pulls: list,
    pr: dict,
    pr_files: list,
    head_commit: dict,
    manifest_source: dict,
    fleet_metadata: dict,
    postgresql_metadata: dict,
    admission_metadata: dict,
    head_check_runs: dict,
    head_workflow_runs: dict,
    origin_run: dict,
    origin_jobs: dict,
    origin_artifacts: dict,
    origin_app: dict | None = None,
    origin_run_compare: dict | None = None,
    local_auth_policy: dict | None = None,
    expected_extension: str | None = None,
    expected_candidate_branch: str | None = None,
    expected_candidate_pr: str | int | None = None,
    expected_merge_sha: str | None = None,
    reusable_workflow_sha: str | None = None,
    today: date | None = None,
    nonpublishing_overrides: dict | None = None,
) -> dict:
    """Run all 10 short-circuit verification stages and return schema-validated audit JSON."""
    # Stage 1: Event, repository, and run context
    if type(repository) is str and repository != CENTRAL_REPOSITORY and LEGACY_REPO_RE.fullmatch(repository):
        _fail(
            CPMA_LEGACY_ONLY_INPUT_REJECTED,
            f"legacy per-extension repository '{repository}' is rejected by central postmerge audit",
        )
    _require(repository == CENTRAL_REPOSITORY, CPMA_INVALID_EVENT_CONTEXT, "repository must be pgextwin/build")
    _require(event_name == "push", CPMA_INVALID_EVENT_CONTEXT, "event_name must be 'push'")
    _require(ref == "refs/heads/main", CPMA_INVALID_EVENT_CONTEXT, "ref must be 'refs/heads/main'")
    _require(type(run_attempt) is int and run_attempt == 1, CPMA_INVALID_EVENT_CONTEXT, "run_attempt must be 1")
    _require(is_positive_int(audit_run_id), CPMA_INVALID_EVENT_CONTEXT, "audit_run_id must be positive int")
    _require(type(event) is dict, CPMA_INVALID_EVENT_CONTEXT, "event payload must be an object")
    _require(
        event.get("created") is False and event.get("deleted") is False,
        CPMA_INVALID_EVENT_CONTEXT,
        "push event must not be branch creation or deletion",
    )
    _require(
        (event.get("repository") or {}).get("full_name") == CENTRAL_REPOSITORY,
        CPMA_INVALID_EVENT_CONTEXT,
        "event.repository.full_name must be pgextwin/build",
    )
    before = event.get("before")
    after = event.get("after")
    _require(
        is_sha40(before) and is_sha40(after) and after == github_sha and before != after,
        CPMA_INVALID_EVENT_CONTEXT,
        "event before/after SHAs are invalid or do not match github_sha",
    )
    event_commits = event.get("commits")
    _require(
        type(event_commits) is list
        and len(event_commits) == 1
        and type(event_commits[0]) is dict
        and event_commits[0].get("id") == after,
        CPMA_INVALID_EVENT_CONTEXT,
        "push event must contain exactly one commit matching after SHA",
    )
    effective_reusable_sha = after if reusable_workflow_sha is None else reusable_workflow_sha
    _require(is_sha40(effective_reusable_sha), CPMA_INVALID_EVENT_CONTEXT, "reusable_workflow_sha must be 40-hex")

    # Stage 2: Protected main & required status check 'resolver' (App 15368)
    _check_branch_protection(branch, after)

    # Stage 3: Merge actor & unique merged PR
    actor = (event.get("sender") or {}).get("login")
    _require(
        type(actor) is str and actor in candidate_merge_identity.ALLOWED_ACTORS,
        CPMA_UNAUTHORIZED_MERGE_ACTOR,
        f"push sender '{actor}' is not an allowed merge actor",
    )
    _require(
        type(linked_pulls) is list
        and len(linked_pulls) == 1
        and type(linked_pulls[0]) is dict
        and is_positive_int(linked_pulls[0].get("number")),
        CPMA_PR_IDENTITY_MISMATCH,
        "after commit must map to exactly one pull request",
    )
    pr_number = linked_pulls[0]["number"]
    _require(
        type(pr) is dict
        and pr.get("number") == pr_number
        and pr.get("state") == "closed"
        and pr.get("merged") is True
        and pr.get("draft") is False
        and pr.get("merge_commit_sha") == after
        and (pr.get("base") or {}).get("ref") == "main"
        and ((pr.get("base") or {}).get("repo") or {}).get("full_name") == CENTRAL_REPOSITORY
        and ((pr.get("head") or {}).get("repo") or {}).get("full_name") == CENTRAL_REPOSITORY,
        CPMA_PR_IDENTITY_MISMATCH,
        "PR is not a closed, non-draft, same-repo merged PR matching after SHA",
    )
    merged_by = (pr.get("merged_by") or {}).get("login")
    _require(
        type(merged_by) is str and merged_by == actor and merged_by in candidate_merge_identity.ALLOWED_ACTORS,
        CPMA_UNAUTHORIZED_MERGE_ACTOR,
        f"PR merged_by '{merged_by}' does not match allowed push sender '{actor}'",
    )

    # Stage 4: Central branch format, PR marker & caller input cross-check
    head_ref = (pr.get("head") or {}).get("ref")
    if isinstance(head_ref, str):
        legacy_parsed = None
        try:
            legacy_parsed = candidate_branch.parse_branch(head_ref, allow_legacy=True, allow_central=False)
        except ValueError:
            legacy_parsed = None
        if legacy_parsed is not None and legacy_parsed.style == "legacy":
            _fail(
                CPMA_LEGACY_ONLY_INPUT_REJECTED,
                f"legacy 2-segment candidate branch '{head_ref}' is forbidden on central pgextwin/build",
            )

    if not has_candidate_signal(pr):
        _fail(
            CPMA_NOT_CENTRAL_CANDIDATE,
            "PR has no central candidate signals (normal or manual PR cannot enter central candidate audit)",
        )

    try:
        parsed_branch = candidate_branch.parse_branch(head_ref, allow_legacy=False, allow_central=True)
    except ValueError as exc:
        raise CentralPostmergeAuditError(
            CPMA_NOT_CENTRAL_CANDIDATE,
            f"PR head ref '{head_ref}' is not a valid central candidate branch",
        ) from exc

    extension = parsed_branch.extension
    candidate_id = parsed_branch.candidate_id
    body = pr.get("body")
    _require(
        type(body) is str
        and body.count(CANDIDATE_MARKER_PREFIX) == 1
        and CANDIDATE_MARKER_RE.findall(body) == [candidate_id],
        CPMA_CANDIDATE_MARKER_MISMATCH,
        "PR body must contain exactly one pgextwin-candidate:v1 marker matching branch candidateId",
    )

    if expected_extension is not None and expected_extension != extension:
        _fail(CPMA_CALLER_INPUT_MISMATCH, "caller expected_extension does not match independently fetched extension")
    if expected_candidate_branch is not None and expected_candidate_branch != head_ref:
        _fail(CPMA_CALLER_INPUT_MISMATCH, "caller expected_candidate_branch does not match PR head.ref")
    if expected_candidate_pr is not None and str(expected_candidate_pr) != str(pr_number):
        _fail(CPMA_CALLER_INPUT_MISMATCH, "caller expected_candidate_pr does not match PR number")
    if expected_merge_sha is not None and expected_merge_sha != after:
        _fail(CPMA_CALLER_INPUT_MISMATCH, "caller expected_merge_sha does not match push after SHA")

    # Stage 5: --merge 2-parent commit lineage
    head_sha = (pr.get("head") or {}).get("sha")
    _require(is_sha40(head_sha), CPMA_PR_IDENTITY_MISMATCH, "PR head SHA is invalid")
    _require(type(commit) is dict and commit.get("sha") == after, CPMA_INVALID_MERGE_LINEAGE, "commit SHA mismatch")
    commit_parents = commit.get("parents")
    _require(
        type(commit_parents) is list
        and len(commit_parents) == 2
        and all(type(p) is dict for p in commit_parents)
        and [p.get("sha") for p in commit_parents] == [before, head_sha],
        CPMA_INVALID_MERGE_LINEAGE,
        "merge commit must have exactly 2 parents [before, pr.head.sha]",
    )
    _require(
        type(head_commit) is dict and head_commit.get("sha") == head_sha,
        CPMA_INVALID_MERGE_LINEAGE,
        "PR head commit SHA mismatch",
    )
    head_parents = head_commit.get("parents")
    _require(
        type(head_parents) is list
        and len(head_parents) == 1
        and type(head_parents[0]) is dict
        and head_parents[0].get("sha") == before,
        CPMA_INVALID_MERGE_LINEAGE,
        "PR head commit must have single parent equal to push before SHA",
    )

    # Stage 6: Single changed path, CB70-03 cross-extension rejection, local_auth_central P1-P7
    registered = _registered_fleet_extensions(fleet_metadata)
    commit_blob = _validate_single_manifest_change(
        commit.get("files"), extension=extension, registered_extensions=registered, label="commit.files"
    )
    pr_blob = _validate_single_manifest_change(
        pr_files, extension=extension, registered_extensions=registered, label="pr_files"
    )
    head_blob = _validate_single_manifest_change(
        head_commit.get("files"), extension=extension, registered_extensions=registered, label="head_commit.files"
    )
    _require(
        commit_blob == pr_blob == head_blob,
        CPMA_MANIFEST_INVALID,
        "manifest blob SHA differs across merge commit, PR files, and PR head commit",
    )
    manifest_blob_sha = commit_blob
    manifest_path = f"extensions/{extension}/extension.json"

    # Stage 7: Central declaration validation & fleet/admission/lifecycle reconciliation
    _require(
        type(manifest_source) is dict and manifest_source.get("sha") == manifest_blob_sha,
        CPMA_MANIFEST_INVALID,
        "manifest Contents API blob SHA does not match committed blob SHA",
    )
    try:
        manifest = github_contents.decode_json_file(manifest_source, manifest_path)
    except (ValueError, TypeError) as exc:
        raise CentralPostmergeAuditError(CPMA_MANIFEST_INVALID, f"invalid manifest Contents payload: {exc}") from exc

    decl_errors = central_extension.validate_declaration(manifest, expected_name=extension)
    _require(not decl_errors, CPMA_MANIFEST_INVALID, f"central declaration invalid: {'; '.join(decl_errors)}")
    _require(
        extension in registered,
        CPMA_MANIFEST_INVALID,
        f"extension '{extension}' is not registered in automation-fleet.json",
    )
    if local_auth_policy is not None:
        _require(
            type(local_auth_policy) is dict and local_auth_policy.get("publication") is False,
            CPMA_NONPUBLISHING_VIOLATION,
            "local-candidate-authority.json must keep publication=false",
        )
    effective_today = datetime.now(timezone.utc).date() if today is None else today
    maintained_majors, upstream_pins = _compute_majors_and_pins(
        manifest,
        extension=extension,
        postgresql_metadata=postgresql_metadata,
        admission_metadata=admission_metadata,
        today=effective_today,
    )

    # Stage 8: Central App origin verification
    candidate_origin = _verify_central_origin(
        pr=pr,
        extension=extension,
        candidate_id=candidate_id,
        branch=head_ref,
        before=before,
        head_sha=head_sha,
        manifest_blob_sha=manifest_blob_sha,
        manifest=manifest,
        origin_app=origin_app,
        origin_run=origin_run,
        origin_jobs=origin_jobs,
        origin_artifacts=origin_artifacts,
        origin_run_compare=origin_run_compare,
    )

    # Stage 9: PR head required check 'resolver' & selective CI
    required_check = _verify_required_checks(
        extension=extension,
        head_sha=head_sha,
        head_check_runs=head_check_runs,
        head_workflow_runs=head_workflow_runs,
    )

    # Stage 10: Nonpublishing 4-flag guarantee & Draft 2020-12 JSON Schema validation
    flags = {field: False for field in NONPUBLISHING_FIELDS}
    if nonpublishing_overrides:
        flags.update(nonpublishing_overrides)
    for field in NONPUBLISHING_FIELDS:
        _require(flags[field] is False, CPMA_NONPUBLISHING_VIOLATION, f"{field} must be false")

    result = {
        "schemaVersion": 1,
        "status": "MERGED_CENTRAL_CANDIDATE_NONPUBLISHING",
        "repository": CENTRAL_REPOSITORY,
        "route": "central_candidate_merge",
        "mainMergeSha": after,
        "mainParentBeforeSha": before,
        "candidateHeadSha": head_sha,
        "mergeCommitParentCount": 2,
        "mergeCommitParents": [before, head_sha],
        "evidenceShaSource": "json_artifact_only",
        "booleanOutputNotShaEvidence": True,
        "extension": extension,
        "manifestPath": manifest_path,
        "manifestBlobSha": manifest_blob_sha,
        "candidateId": candidate_id,
        "candidateBranch": head_ref,
        "candidatePr": pr_number,
        "mergeActor": actor,
        "callerWorkflowPath": CALLER_WORKFLOW_PATH,
        "reusableWorkflowRepository": CENTRAL_REPOSITORY,
        "reusableWorkflowPath": REUSABLE_WORKFLOW_PATH,
        "reusableWorkflowSha": effective_reusable_sha,
        "auditRunId": audit_run_id,
        "auditRunAttempt": 1,
        "auditEvent": "push",
        "auditRef": "refs/heads/main",
        "requiredCheck": required_check,
        "candidateOrigin": candidate_origin,
        "maintainedMajors": maintained_majors,
        "upstreamPins": upstream_pins,
        "signedArtifactsVerified": flags["signedArtifactsVerified"],
        "publishableReceipt": flags["publishableReceipt"],
        "publicationAuthorized": flags["publicationAuthorized"],
        "automaticReleaseEnabled": flags["automaticReleaseEnabled"],
    }
    return validate_audit_artifact(result)
