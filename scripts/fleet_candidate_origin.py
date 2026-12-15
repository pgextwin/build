"""Join a GitHub App proposal to its original protected Build schedule (GET only)."""
from __future__ import annotations

import base64
import copy
from datetime import timedelta
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
from urllib.error import HTTPError
from urllib.request import Request, build_opener

ROOT = Path(__file__).resolve().parents[1]
BUILD = "pgextwin/build"
WATCH = ".github/workflows/fleet-upstream-watch.yml"
MANIFEST = "config/extension.json"
SHA = re.compile(r"[0-9a-f]{40}")
REPO = re.compile(r"pgextwin/[a-z][a-z0-9_]*")
MARKER = "<!-- pgextwin-fleet-origin:v1:"
UPLOAD_STEP = "Preserve exact App candidate origin"
MAX_RECORD = 32000


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


scheduled = load("verify-scheduled-fleet-candidate")
contents = load("github_contents")
candidate_branch = load("candidate_branch")
APP = json.loads((ROOT / "metadata/fleet-candidate-app.json").read_text(encoding="utf-8"))
BOT = APP["slug"] + "[bot]"
LEGACY = "github-actions[bot]"


class Denied(ValueError):
    pass


def require(ok, message):
    if not ok:
        raise Denied(message)


def positive(value):
    return type(value) is int and value > 0


def sha(value):
    return type(value) is str and SHA.fullmatch(value) is not None


def is_app(pr):
    """Identify a possible App candidate for discovery. This grants no authority."""
    return (pr.get("user") or {}).get("login") == BOT


def app_identity(account):
    return (account.get("login") == BOT and account.get("type") == "Bot"
            and type(account.get("id")) is int and account["id"] == APP["botUserId"])


def check_app(api):
    app = api("apps/" + APP["slug"])
    require(app.get("id") == APP["appId"] and app.get("slug") == APP["slug"]
            and (app.get("owner") or {}).get("login") == "pgextwin",
            "dedicated candidate App ID, slug or owner differs")


def canonical(record):
    return json.dumps(record, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def marker(record):
    data = canonical(record)
    require(len(data) <= MAX_RECORD, "candidate origin evidence is oversized")
    return MARKER + base64.b64encode(data).decode("ascii") + " -->"


def parse_marker(body):
    require(type(body) is str and body.count(MARKER) == 1,
            "missing or duplicate candidate origin record")
    encoded, delimiter, _ = body.split(MARKER, 1)[1].partition(" -->")
    require(delimiter and 0 < len(encoded) <= 4 * ((MAX_RECORD + 2) // 3),
            "malformed candidate origin record")
    record = scheduled.strict_json(base64.b64decode(encoded, validate=True).decode("ascii"))
    require(type(record) is dict and marker(record) == MARKER + encoded + delimiter,
            "noncanonical candidate origin record")
    return record


def proof_bytes(record, number):
    return canonical({"origin": record, "pullRequest": number})


def require_legacy_repository(repository):
    require(repository != BUILD,
            "central repository pgextwin/build is outside legacy fleet_candidate_origin")


def artifact_prefix(repo):
    if repo == BUILD:
        # Shared with scripts/fleet-candidate.py and scripts/central-postmerge-audit.py
        # for central candidate origin artifacts ("candidate-origin-build-<sha256>").
        return "candidate-origin-build-"
    return "candidate-origin-" + repo.split("/")[1] + "-"


def artifact_name(repo, record, number):
    return artifact_prefix(repo) + hashlib.sha256(proof_bytes(record, number)).hexdigest()


def github(path):
    # Caller GITHUB_TOKEN may lack Actions access across public repositories.
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    try:
        return json_get(path, token)
    except HTTPError as exc:
        if not token or exc.code not in (401, 403, 404):
            raise
        return json_get(path, None)


def json_get(path, token):
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if token:
        headers["Authorization"] = "Bearer " + token
    request = Request("https://api.github.com/" + path, headers=headers, method="GET")
    with build_opener(scheduled.NoRedirect()).open(request, timeout=20) as response:
        raw = response.read(2 * 1024 * 1024 + 1)
    require(len(raw) <= 2 * 1024 * 1024, "oversized GitHub metadata")
    return scheduled.strict_json(raw.decode("utf-8"))


def scope(repository):
    require_legacy_repository(repository)
    require(type(repository) is str and REPO.fullmatch(repository), "invalid candidate target")
    fleet = json.loads((ROOT / "metadata/automation-fleet.json").read_text(encoding="utf-8"))
    rows = [row for row in fleet["entries"] if row.get("repository") == repository]
    require(len(rows) == 1 and rows[0].get("mode") == "BUILD"
            and rows[0].get("candidateEnabled") is True,
            "repository is outside the registered candidate fleet")


def validate_pr(repository, pr, record):
    require(app_identity(pr.get("user") or {}) and positive(pr.get("number")),
            "candidate author does not match the pinned App bot user")
    app = pr.get("performed_via_github_app")
    require(app is None or (type(app) is dict and app.get("id") == APP["appId"]),
            "PR GitHub App differs from the pinned App")
    head = pr.get("head") or {}
    base = pr.get("base") or {}
    repo_id = record.get("repositoryId")
    branch = head.get("ref", "")
    decision = record.get("decision")
    require(type(decision) is dict, "candidate origin decision is missing")
    extension = decision.get("extension")
    try:
        central = candidate_branch.branch_style_for_repository(repository, extension) == "central"
        candidate = candidate_branch.parse_branch(branch, expected_extension=extension,
                                                  allow_legacy=not central, allow_central=central)
    except ValueError as exc:
        raise Denied("candidate origin branch does not match the repository and extension") from exc
    require(record.get("schemaVersion") == 1 and record.get("repository") == repository
            and positive(repo_id) and record.get("appId") == APP["appId"]
            and record.get("botUserId") == APP["botUserId"]
            and base.get("ref") == "main" and sha(record.get("baseSha"))
            and sha(record.get("headSha")) and head.get("sha") == record["headSha"]
            and all((info.get("repo") or {}).get("id") == repo_id
                    and (info.get("repo") or {}).get("full_name") == repository
                    for info in (head, base))
            and "<!-- pgextwin-candidate:v1:" + candidate.candidate_id + " -->" in pr["body"],
            "candidate origin does not match exact PR, repository, head or base ref")
    require(decision.get("schemaVersion") == 1
            and decision.get("status") == "candidate" and decision.get("releasePolicy") == "manual-only"
            and decision.get("candidateId") == candidate.candidate_id and decision.get("branch") == branch
            and decision.get("firstRelease") is not True and sha(record.get("manifestBlob")),
            "original decision does not identify the exact stable candidate")
    return decision


def inventory(doc, field):
    rows = doc.get(field)
    require(type(rows) is list and doc.get("total_count") == len(rows) < 100
            and all(type(row) is dict for row in rows), "incomplete central " + field)
    return rows


def unique(rows, name):
    matches = [row for row in rows if row.get("name") == name]
    require(len(matches) == 1, "missing or duplicate central evidence: " + name)
    return matches[0]


def validate_run(api, repository, pr, record):
    require_legacy_repository(repository)
    run_id = record.get("runId")
    source = record.get("runSha")
    decision_id = record.get("decisionArtifactId")
    require(positive(run_id) and positive(decision_id) and sha(source)
            and type(record.get("runAttempt")) is int and record["runAttempt"] == 1,
            "invalid original central run, attempt or decision ID")
    build = "repos/" + BUILD + "/"
    run_path = build + "actions/runs/" + str(run_id)
    run = api(run_path)
    repo_id = APP["buildRepositoryId"]
    require(run.get("id") == run_id and run.get("event") == "schedule"
            and run.get("path") == WATCH and run.get("head_branch") == "main"
            and run.get("head_sha") == source and run.get("run_attempt") == 1
            and run.get("status") in ("in_progress", "completed")
            and all((run.get(key) or {}).get("id") == repo_id
                    and (run.get(key) or {}).get("full_name") == BUILD
                    for key in ("repository", "head_repository")),
            "original Run is not the first protected Build fleet schedule")
    main = api(build + "branches/main")
    current = (main.get("commit") or {}).get("sha")
    require(main.get("name") == "main" and main.get("protected") is True and sha(current),
            "central main is not protected")
    if source != current:
        compare = api(build + "compare/" + source + "..." + current)
        require(compare.get("status") == "ahead"
                and (compare.get("merge_base_commit") or {}).get("sha") == source,
                "original Build Run is outside protected main history")

    jobs = inventory(api(run_path + "/attempts/1/jobs?per_page=100"), "jobs")
    scan = unique(jobs, "readonly-fleet")
    writer_name = "Bind fleet candidate " + repository.split("/")[1]
    # GitHub prefixes jobs inside reusable workflows with their callers.
    writers = [job for job in jobs
               if (job.get("name") or "").endswith(" / " + writer_name)]
    require(len(writers) == 1, "candidate writer job missing or ambiguous")
    writer = writers[0]
    for job in (scan, writer):
        require(job.get("run_id") == run_id and job.get("run_attempt") == 1
                and job.get("head_sha") == source and job.get("status") == "completed"
                and job.get("conclusion") == "success", "central scan or writer did not succeed")
    upload = unique(writer.get("steps") or [], UPLOAD_STEP)
    require(upload.get("status") == "completed" and upload.get("conclusion") == "success",
            "central writer did not upload origin evidence")

    artifacts = inventory(api(run_path + "/artifacts?per_page=100"), "artifacts")
    extension = repository.split("/")[1]
    decision = unique(artifacts, "candidate-decision-" + extension)
    origins = [a for a in artifacts if (a.get("name") or "").startswith(artifact_prefix(repository))]
    require(len(origins) == 1 and origins[0].get("name") == artifact_name(repository, record, pr["number"])
            and decision.get("id") == decision_id, "missing, ambiguous or mismatched App origin or plan artifact")
    origin = origins[0]
    for artifact in (decision, origin):
        require(positive(artifact.get("id")) and artifact.get("expired") is False
                and re.fullmatch(r"sha256:[0-9a-f]{64}", artifact.get("digest") or "")
                and 0 < artifact.get("size_in_bytes", 0) <= 262144
                and all((artifact.get("workflow_run") or {}).get(key) == value for key, value in {
                    "id": run_id, "repository_id": repo_id, "head_repository_id": repo_id,
                    "head_branch": "main", "head_sha": source}.items()),
                "central artifact is expired or does not belong to the original Run and commit")
    when = scheduled.timestamp
    created = when(pr.get("created_at"))
    started = when(run.get("created_at"))
    require(started <= when(scan.get("completed_at")) <= when(decision.get("created_at"))
            <= when(writer.get("started_at")) <= created <= when(upload.get("started_at"))
            <= when(origin.get("created_at")) <= when(upload.get("completed_at"))
            <= when(writer.get("completed_at")) and created - started < timedelta(hours=3),
            "stale or unrelated central decision, proposal or writer")
    return origin


def verify_regeneration_chain(api, repository, record):
    """Bind a regenerated decision to the exact closed App PR it supersedes."""
    visited = {record["decision"]["candidateId"]}
    extension = record["decision"].get("extension")
    try:
        style = candidate_branch.branch_style_for_repository(repository, extension)
    except ValueError as exc:
        raise Denied("invalid regeneration repository or extension") from exc

    def walk(current, depth):
        if "regeneration" not in current:
            return
        link = current.get("regeneration")
        require(depth <= 8, "candidate regeneration chain exceeds depth limit")
        require(type(link) is dict and set(link) == {
            "predecessorCandidateId", "predecessorPrNumber"},
            "malformed candidate regeneration pointer")
        predecessor_id = link.get("predecessorCandidateId")
        number = link.get("predecessorPrNumber")
        require(type(predecessor_id) is str and re.fullmatch(r"[0-9a-f]{20}", predecessor_id)
                and positive(number), "malformed candidate regeneration pointer")
        require(predecessor_id not in visited, "candidate regeneration chain contains a cycle")
        visited.add(predecessor_id)
        pr = api("repos/" + repository + "/pulls/" + str(number))
        require(type(pr) is dict and pr.get("number") == number
                and app_identity(pr.get("user") or {}) and pr.get("state") == "closed"
                and pr.get("merged") is False,
                "regeneration predecessor is not a closed, unmerged App PR")
        head, base = pr.get("head") or {}, pr.get("base") or {}
        try:
            predecessor = candidate_branch.parse_branch(head.get("ref"), expected_extension=extension,
                                                        allow_central=style == "central")
        except ValueError as exc:
            raise Denied("regeneration predecessor branch differs") from exc
        require(predecessor.candidate_id == predecessor_id and base.get("ref") == "main",
                "regeneration predecessor branch or base differs")
        body = pr.get("body")
        markers = re.findall(r"<!-- pgextwin-candidate:v1:([0-9a-f]{20}) -->", body or "")
        require(type(body) is str and body.count("<!-- pgextwin-candidate:v1:") == 1
                and markers == [predecessor_id],
                "regeneration predecessor candidate marker is missing, duplicate or mismatched")
        previous = parse_marker(body)
        require(previous.get("repository") == repository
                and previous.get("appId") == APP["appId"]
                and previous.get("botUserId") == APP["botUserId"],
                "regeneration predecessor origin identity differs")
        old_decision = previous.get("decision")
        new_decision = current.get("decision")
        require(type(old_decision) is dict and type(new_decision) is dict
                and old_decision.get("candidateId") == predecessor_id
                and old_decision.get("branch") == predecessor.branch
                and {k: v for k, v in old_decision.items() if k not in ("candidateId", "branch")} ==
                {k: v for k, v in new_decision.items() if k not in ("candidateId", "branch")},
                "regeneration predecessor decision differs from successor")
        walk(previous, depth + 1)

    walk(record, 1)


def verify(repository, pr, *, api=github):
    """Verify the App route independently of any caller-supplied PR audit."""
    require_legacy_repository(repository)
    scope(repository)
    record = parse_marker(pr.get("body"))
    decision = validate_pr(repository, pr, record)
    if "regeneration" in record:
        verify_regeneration_chain(api, repository, record)
    check_app(api)
    artifact = validate_run(api, repository, pr, record)
    target = "repos/" + repository + "/"
    base = record["baseSha"]
    head = record["headSha"]
    branch = api(target + "branches/main")
    require(branch.get("name") == "main" and branch.get("protected") is True,
            "target main is not protected")
    if pr.get("merged") is True:
        merged = pr.get("merge_commit_sha")
        require(sha(merged), "merged candidate has no exact main SHA")
        commit = api(target + "commits/" + merged)
        files = commit.get("files")
        require(pr.get("state") == "closed" and commit.get("sha") == merged
                and [p.get("sha") for p in commit.get("parents", [])] == [base]
                and type(files) is list and len(files) == 1 and files[0].get("filename") == MANIFEST
                and files[0].get("sha") == record["manifestBlob"],
                "merged candidate did not land on its original protected base")
    else:
        require(pr.get("state") == "open" and pr.get("merged") is False
                and (branch.get("commit") or {}).get("sha") == base and pr["base"].get("sha") == base,
                "candidate base is no longer exact protected main")
    commit = api(target + "commits/" + head)
    files = commit.get("files")
    require(commit.get("sha") == head and [p.get("sha") for p in commit.get("parents", [])] == [base]
            and type(files) is list and len(files) == 1
            and files[0].get("filename") == MANIFEST and files[0].get("status") == "modified"
            and files[0].get("sha") == record["manifestBlob"],
            "candidate head is no longer the original manifest-only child of protected main")
    source = api(target + "contents/" + MANIFEST + "?ref=" + head)
    require(source.get("sha") == record["manifestBlob"], "candidate manifest blob differs")
    manifest = contents.decode_json_file(source, MANIFEST)
    upstream = manifest.get("upstream") or {}
    updates = decision.get("updates")
    require(manifest.get("name") == decision["extension"]
            and upstream.get("repository") == decision.get("repository")
            and type(updates) is list and bool(updates), "candidate decision source differs")
    per_major = upstream.get("perPostgresql")
    require(type(per_major) is dict or (per_major is None and len(updates) == 1),
            "original decision and candidate source shape differ")
    seen = set()
    for update in updates:
        major = update.get("major")
        require((per_major is None and major is None) or (per_major is not None and type(major) is int),
                "decision uses a different PostgreSQL source layout")
        pins = upstream if per_major is None else per_major.get(str(major))
        require(major not in seen and type(pins) is dict
                and update.get("initialOnly") is False and update.get("pinOnly") is False
                and sha(update.get("commit"))
                and all(update.get(field) == pins.get(field) and update.get(field)
                        for field in ("ref", "version", "commit")), "planned upstream pins differ from head")
        seen.add(major)
    return {"record": record, "artifactId": artifact["id"]}


def author(repository, pr, *, verify_origin=None, denied=Denied):
    """Retain the existing local bot check and require a complete App origin."""
    if (pr.get("user") or {}).get("login") == LEGACY:
        return None
    if not is_app(pr) or verify_origin is None:
        raise denied("candidate PR author is not bound to an approved bot origin")
    try:
        return verify_origin(repository, pr)
    except (ValueError, OSError, KeyError, TypeError, AttributeError) as exc:
        raise denied("dedicated App origin denied: " + str(exc)) from exc


def summary(evidence):
    if evidence is None:
        return {}
    record = evidence["record"]
    return {"candidateOrigin": {
        "repository": BUILD, "runId": record["runId"], "runAttempt": record["runAttempt"],
        "decisionArtifactId": record["decisionArtifactId"], "originArtifactId": evidence["artifactId"],
    }}


def _root_candidate_id(decision):
    updates = decision.get("updates")
    repo = decision.get("repository")
    require(isinstance(repo, str) and bool(repo) and type(updates) is list and bool(updates),
            "candidate decision updates are missing")
    tuples = []
    for item in updates:
        require(type(item) is dict and sha(item.get("commit"))
                and isinstance(item.get("ref"), str) and bool(item["ref"])
                and isinstance(item.get("version"), str) and bool(item["version"])
                and isinstance(item.get("oldRef"), str) and bool(item["oldRef"])
                and isinstance(item.get("oldVersion"), str) and bool(item["oldVersion"])
                and item.get("initialOnly") is False and item.get("pinOnly") is False,
                "candidate decision does not represent a stable update")
        major = item.get("major")
        require(major is None or type(major) is int, "candidate decision major is invalid")
        tuples.append((major, item["ref"], item["commit"]))
    stable = json.dumps(sorted(tuples, key=lambda x: str(x[0])), separators=(",", ":"))
    return hashlib.sha256((repo + "\n" + stable).encode()).hexdigest()[:20]


def _regenerated_candidate_id(predecessor_id, predecessor_number):
    material = f"pgextwin-candidate-regeneration:v1\n{predecessor_id}\n{predecessor_number}"
    return hashlib.sha256(material.encode()).hexdigest()[:20]


def _verify_central_regeneration_chain(api, record, extension, root_id):
    """Verify the full regeneration chain from root_id up to record['decision']['candidateId']."""
    visited = {record["decision"]["candidateId"]}

    def walk(current, depth):
        current_decision = current.get("decision")
        require(type(current_decision) is dict, "candidate regeneration decision is missing")
        current_id = current_decision.get("candidateId")
        if "regeneration" not in current:
            require(current_id == root_id,
                    "candidate origin root candidateId does not match update tuple")
            return
        link = current.get("regeneration")
        require(depth <= 8, "candidate regeneration chain exceeds depth limit")
        require(type(link) is dict and set(link) == {
            "predecessorCandidateId", "predecessorPrNumber"},
            "malformed candidate regeneration pointer")
        predecessor_id = link.get("predecessorCandidateId")
        number = link.get("predecessorPrNumber")
        require(type(predecessor_id) is str and re.fullmatch(r"[0-9a-f]{20}", predecessor_id)
                and positive(number), "malformed candidate regeneration pointer")
        require(current_id == _regenerated_candidate_id(predecessor_id, number),
                "regenerated candidateId does not match predecessor hash")
        require(predecessor_id not in visited, "candidate regeneration chain contains a cycle")
        visited.add(predecessor_id)
        pr = api(f"repos/{BUILD}/pulls/{number}")
        require(type(pr) is dict and pr.get("number") == number
                and app_identity(pr.get("user") or {}) and pr.get("state") == "closed"
                and pr.get("merged") is False,
                "regeneration predecessor is not a closed, unmerged App PR")
        head, base = pr.get("head") or {}, pr.get("base") or {}
        try:
            predecessor = candidate_branch.parse_branch(
                head.get("ref"), expected_extension=extension,
                allow_legacy=False, allow_central=True)
        except ValueError as exc:
            raise Denied("regeneration predecessor branch differs") from exc
        require(predecessor.candidate_id == predecessor_id and base.get("ref") == "main"
                and (base.get("repo") or {}).get("id") == APP["buildRepositoryId"]
                and (head.get("repo") or {}).get("id") == APP["buildRepositoryId"],
                "regeneration predecessor branch, base or repository differs")
        body = pr.get("body")
        markers = re.findall(r"<!-- pgextwin-candidate:v1:([0-9a-f]{20}) -->", body or "")
        require(type(body) is str and body.count("<!-- pgextwin-candidate:v1:") == 1
                and markers == [predecessor_id],
                "regeneration predecessor candidate marker is missing, duplicate or mismatched")
        previous = parse_marker(body)
        require(previous.get("repository") == BUILD
                and previous.get("repositoryId") == APP["buildRepositoryId"]
                and previous.get("appId") == APP["appId"]
                and previous.get("botUserId") == APP["botUserId"],
                "regeneration predecessor origin identity differs")
        old_decision = previous.get("decision")
        require(type(old_decision) is dict
                and old_decision.get("candidateId") == predecessor_id
                and old_decision.get("branch") == predecessor.branch
                and {k: v for k, v in old_decision.items()
                     if k not in ("candidateId", "branch", "detectedAt")} ==
                {k: v for k, v in current_decision.items()
                     if k not in ("candidateId", "branch", "detectedAt")},
                "regeneration predecessor decision differs from successor")
        walk(previous, depth + 1)

    walk(record, 1)


def _is_owner_account(account, owner_login, owner_id):
    return (type(account) is dict
            and account.get("login") == owner_login
            and type(account.get("id")) is int and account["id"] == owner_id
            and account.get("type") == "User")


def _extract_packaging_adjustments(manifest):
    require(type(manifest) is dict, "manifest must be a JSON object")
    normalized = copy.deepcopy(manifest)
    adjustments = {}

    def normalize_rows(scope_key, rows):
        if type(rows) is not list:
            return
        for idx, row in enumerate(rows):
            if type(row) is not dict:
                continue
            if "expectedCount" in row:
                val = row["expectedCount"]
                require(row.get("source") not in ("license", "licenseDocument")
                        and row.get("optional") is not True
                        and type(val) is int and val >= 1,
                        "invalid packaging expectedCount in manifest")
                adjustments[(scope_key, idx, "expectedCount")] = val
                row["expectedCount"] = None
            if "requiredMatches" in row:
                req = row["requiredMatches"]
                require("expectedCount" in row
                        and row.get("source") not in ("license", "licenseDocument")
                        and row.get("optional") is not True
                        and type(req) is list and len(req) >= 1
                        and all(type(item) is str and bool(item)
                                and "/" not in item and "\\" not in item and ".." not in item
                                for item in req)
                        and len(set(req)) == len(req),
                        "invalid packaging requiredMatches in manifest")
                adjustments[(scope_key, idx, "requiredMatches")] = list(req)
                row["requiredMatches"] = None

    packaging = normalized.get("packaging")
    if type(packaging) is dict:
        normalize_rows("files", packaging.get("files"))
        per_pg = packaging.get("perPostgresql")
        if type(per_pg) is dict:
            for major, sub in per_pg.items():
                if type(sub) is dict:
                    normalize_rows(f"perPostgresql.{major}.files", sub.get("files"))
    return normalized, adjustments


def _verify_owner_manifest_packaging_adjustments(origin_manifest, target_manifest):
    """Allow an owner follow-up PR commit to adjust ONLY existing non-license expectedCount/requiredMatches."""
    norm_origin, origin_adj = _extract_packaging_adjustments(origin_manifest)
    norm_target, target_adj = _extract_packaging_adjustments(target_manifest)
    require(bool(origin_adj) and origin_adj.keys() == target_adj.keys()
            and canonical(norm_origin) == canonical(norm_target),
            "owner follow-up manifest edit may only adjust existing non-license packaging expectedCount or requiredMatches fields")
    require(any(origin_adj[k] != target_adj[k] for k in origin_adj),
            "owner follow-up manifest blob changed without adjusting packaging expectedCount or requiredMatches")


SHARED_BUILD_INPUT_PATHS = (
    (".gitattributes",),
    ("metadata", "postgresql.json"),
    ("scripts", "central-signing-auth.py"),
    ("scripts", "msvc-direct-build.ps1"),
    ("scripts", "resolve-matrix.ps1"),
)

EXTENSION_SHARED_BUILD_INPUT_PATHS = {
    "anon": (("scripts", "pgrx-build.ps1"),),
}

PARENT_DIR_OPTIONAL_CONFIG_NAMES = frozenset((
    ".cargo",
    ".gitattributes",
    "directory.build.props",
    "directory.build.rsp",
    "directory.build.targets",
    "directory.packages.props",
    "directory.solution.props",
    "directory.solution.targets",
    "global.json",
    "msbuild.rsp",
    "nuget.config",
    "rust-toolchain",
    "rust-toolchain.toml",
))

EXTENSION_BUILD_DEPENDENCIES = {
    "pgfaceting": ("roaringbitmap",),
}


def followup_attestation_command(extension, pr_number, pr_head_sha, extension_tree_sha):
    return (f"/pgextwin attest-followup ext={extension} pr={pr_number} "
            f"head={pr_head_sha} tree={extension_tree_sha}")


def _verify_owner_followup_attestation(api, build, *, extension, pr_number, pr_head_sha,
                                       extension_tree_sha, owner_login, owner_id):
    comments = api(f"{build}issues/{pr_number}/comments?per_page=100")
    require(type(comments) is list and len(comments) < 100
            and all(type(c) is dict for c in comments),
            "PR comments list is malformed or truncated")
    expected_issue_url = f"https://api.github.com/{build}issues/{pr_number}"
    expected_body = followup_attestation_command(
        extension, pr_number, pr_head_sha, extension_tree_sha)
    matched = False
    for comment in comments:
        if (positive(comment.get("id"))
                and comment.get("issue_url") == expected_issue_url
                and _is_owner_account(comment.get("user"), owner_login, owner_id)
                and comment.get("performed_via_github_app") is None
                and isinstance(comment.get("created_at"), str)
                and comment.get("updated_at") == comment.get("created_at")
                and comment.get("body") == expected_body):
            scheduled.timestamp(comment["created_at"])
            matched = True
            break
    require(matched,
            "follow-up PR commits require an unedited owner attestation comment "
            "binding PR head and extension tree")


def _tree_entry_by_path(tree_doc, expected_sha, path, *, expected_type="tree", allow_missing=False):
    require(type(tree_doc) is dict and tree_doc.get("sha") == expected_sha
            and tree_doc.get("truncated") is not True
            and type(tree_doc.get("tree")) is list,
            f"Git tree {expected_sha} is malformed or truncated")
    ci_matches = [entry for entry in tree_doc["tree"]
                  if type(entry) is dict and isinstance(entry.get("path"), str)
                  and entry["path"].casefold() == path.casefold()]
    if allow_missing and not ci_matches:
        return None
    require(len(ci_matches) == 1 and ci_matches[0].get("path") == path,
            f"Git tree {expected_sha} missing unique exact-case entry '{path}'")
    entry = ci_matches[0]
    mode = entry.get("mode")
    kind = entry.get("type")
    obj_sha = entry.get("sha")
    if expected_type == "tree":
        require(mode == "040000" and kind == "tree" and sha(obj_sha),
                f"Git tree entry '{path}' must be a directory tree (mode 040000) with 40-hex SHA")
    elif expected_type == "blob":
        require(mode in ("100644", "100755") and kind == "blob" and sha(obj_sha),
                f"Git tree entry '{path}' must be a regular file blob (mode 100644/100755) with 40-hex SHA")
    elif expected_type == "any":
        require(isinstance(mode, str) and bool(mode) and isinstance(kind, str) and bool(kind) and sha(obj_sha),
                f"Git tree entry '{path}' is malformed or missing 40-hex SHA")
    else:
        raise Denied(f"unsupported expected Git tree entry type '{expected_type}'")
    return (mode, kind, obj_sha)


def _fetch_tree(api, build, tree_sha, cache):
    if tree_sha not in cache:
        cache[tree_sha] = api(f"{build}git/trees/{tree_sha}")
    return cache[tree_sha]


def _resolve_tree_path_entry(api, build, root_tree, root_tree_sha, parts, cache, *,
                             expected_type="blob", allow_missing=False):
    cur_tree = root_tree
    cur_sha = root_tree_sha
    for directory in parts[:-1]:
        _, _, next_sha = _tree_entry_by_path(cur_tree, cur_sha, directory, expected_type="tree")
        cur_tree = _fetch_tree(api, build, next_sha, cache)
        cur_sha = next_sha
    entry = _tree_entry_by_path(
        cur_tree, cur_sha, parts[-1], expected_type=expected_type, allow_missing=allow_missing)
    return ("/".join(parts), entry)


def _build_input_tree_entries(api, build, commit_sha, extension, *, commit_obj=None, tree_cache=None):
    cache = {} if tree_cache is None else tree_cache
    commit = commit_obj if (type(commit_obj) is dict and commit_obj.get("sha") == commit_sha) else api(
        f"{build}commits/{commit_sha}")
    require(type(commit) is dict and commit.get("sha") == commit_sha,
            f"commit {commit_sha} missing or mismatched")
    root_tree_sha = ((commit.get("commit") or {}).get("tree") or {}).get("sha")
    require(sha(root_tree_sha), f"commit {commit_sha} missing valid root tree SHA")
    root_tree = _fetch_tree(api, build, root_tree_sha, cache)

    _, _, extensions_tree_sha = _tree_entry_by_path(root_tree, root_tree_sha, "extensions", expected_type="tree")
    extensions_tree = _fetch_tree(api, build, extensions_tree_sha, cache)
    ext_tree_entry = _tree_entry_by_path(extensions_tree, extensions_tree_sha, extension, expected_type="tree")

    dep_entries = tuple(
        (dep_ext, _tree_entry_by_path(extensions_tree, extensions_tree_sha, dep_ext, expected_type="tree"))
        for dep_ext in EXTENSION_BUILD_DEPENDENCIES.get(extension, ())
    )

    shared_paths = SHARED_BUILD_INPUT_PATHS + EXTENSION_SHARED_BUILD_INPUT_PATHS.get(extension, ())
    shared_entries = [
        _resolve_tree_path_entry(api, build, root_tree, root_tree_sha, parts, cache, expected_type="blob")
        for parts in shared_paths
    ]
    optional_entries = []
    for prefix, tree_doc, tree_sha in (
        ("", root_tree, root_tree_sha),
        ("extensions/", extensions_tree, extensions_tree_sha),
    ):
        require(type(tree_doc) is dict and tree_doc.get("sha") == tree_sha
                and tree_doc.get("truncated") is not True
                and type(tree_doc.get("tree")) is list,
                f"Git tree {tree_sha} is malformed or truncated")
        for entry in tree_doc["tree"]:
            if type(entry) is not dict:
                continue
            name = entry.get("path")
            if not isinstance(name, str) or name.casefold() not in PARENT_DIR_OPTIONAL_CONFIG_NAMES:
                continue
            if prefix == "" and name == ".gitattributes":
                continue
            mode = entry.get("mode")
            kind = entry.get("type")
            obj_sha = entry.get("sha")
            require(isinstance(mode, str) and bool(mode)
                    and isinstance(kind, str) and bool(kind) and sha(obj_sha),
                    f"Git tree entry '{prefix}{name}' is malformed or missing 40-hex SHA")
            optional_entries.append((f"{prefix}{name}", mode, kind, obj_sha))
    optional_entries.sort()
    return (ext_tree_entry, dep_entries, tuple(shared_entries), tuple(optional_entries))


def _normalized_commit_files(files, change_statuses):
    require(type(files) is list and 0 < len(files) < 100
            and all(type(entry) is dict for entry in files),
            "commit or PR file list is empty, malformed or truncated")
    normalized = []
    for entry in files:
        filename = entry.get("filename")
        status = entry.get("status")
        blob_sha = entry.get("sha")
        previous = entry.get("previous_filename")
        require(isinstance(filename, str) and bool(filename)
                and isinstance(status, str) and status in change_statuses
                and status != "changed"
                and sha(blob_sha)
                and (previous is None or (isinstance(previous, str) and bool(previous))),
                "commit or PR file entry is malformed or missing blob SHA")
        normalized.append((filename, status, previous, blob_sha))
    normalized.sort()
    return normalized


def _verify_manifest_matches_decision(manifest, decision, extension):
    upstream = manifest.get("upstream") or {}
    updates = decision.get("updates")
    require(manifest.get("name") == extension == decision.get("extension")
            and upstream.get("repository") == decision.get("repository")
            and type(updates) is list and bool(updates),
            "candidate decision source differs from manifest")
    per_major = upstream.get("perPostgresql")
    require(type(per_major) is dict or (per_major is None and len(updates) == 1),
            "original decision and candidate source shape differ")
    seen = set()
    for update in updates:
        major = update.get("major")
        require((per_major is None and major is None)
                or (per_major is not None and type(major) is int),
                "decision uses a different PostgreSQL source layout")
        pins = upstream if per_major is None else per_major.get(str(major))
        require(major not in seen and type(pins) is dict
                and update.get("initialOnly") is False and update.get("pinOnly") is False
                and sha(update.get("commit"))
                and all(update.get(field) == pins.get(field) and update.get(field)
                        for field in ("ref", "version", "commit")),
                "planned upstream pins differ from candidate manifest")
        seen.add(major)


def verify_central_merged_candidate(api, *, extension, pr_number, target_main_sha,
                                    expected_manifest_blob, registered_extensions):
    """Verify a merged central bot candidate PR, its origin schedule Run, and H1 lineage."""
    local_auth_central = load("local_auth_central")
    require(local_auth_central.valid_extension_name(extension), "invalid central extension name")
    require(positive(pr_number), "invalid candidate PR number")
    require(sha(target_main_sha) and sha(expected_manifest_blob), "invalid SHA binding")
    require(isinstance(registered_extensions, (set, frozenset)) and extension in registered_extensions,
            "extension is not registered in the central fleet")

    owner_login = local_auth_central.INITIAL_ANCHOR_OWNER
    owner_id = local_auth_central.INITIAL_ANCHOR_OWNER_ID
    repo_id = APP["buildRepositoryId"]
    manifest_path = f"extensions/{extension}/extension.json"
    build = f"repos/{BUILD}/"

    # 1. Fetch and validate the merged candidate PR.
    pr = api(f"{build}pulls/{pr_number}")
    require(type(pr) is dict and pr.get("number") == pr_number, "candidate PR identity mismatch")
    require(pr.get("state") == "closed" and pr.get("merged") is True
            and isinstance(pr.get("merged_at"), str),
            "candidate PR must be closed and merged")
    scheduled.timestamp(pr["merged_at"])
    require(_is_owner_account(pr.get("merged_by"), owner_login, owner_id),
            "candidate PR must be merged by the configured owner")
    require(app_identity(pr.get("user") or {}),
            "candidate PR author does not match the pinned App bot user")
    via_app = pr.get("performed_via_github_app")
    require(via_app is None or (type(via_app) is dict and via_app.get("id") == APP["appId"]),
            "PR GitHub App differs from the pinned App")

    head = pr.get("head") or {}
    base = pr.get("base") or {}
    branch = head.get("ref", "")
    pr_head_sha = head.get("sha")
    merge_commit_sha = pr.get("merge_commit_sha")
    require(base.get("ref") == "main" and sha(pr_head_sha) and sha(merge_commit_sha)
            and all((info.get("repo") or {}).get("id") == repo_id
                    and (info.get("repo") or {}).get("full_name") == BUILD
                    for info in (head, base)),
            "candidate PR repository, base, head or merge commit is invalid")

    try:
        parsed_branch = candidate_branch.parse_branch(
            branch, expected_extension=extension, allow_legacy=False, allow_central=True)
    except ValueError as exc:
        raise Denied("candidate PR branch does not match central extension naming") from exc

    body = pr.get("body")
    markers = re.findall(r"<!-- pgextwin-candidate:v1:([0-9a-f]{20}) -->", body or "")
    require(type(body) is str and body.count("<!-- pgextwin-candidate:v1:") == 1
            and markers == [parsed_branch.candidate_id],
            "candidate PR marker is missing, duplicate or mismatched")

    # 2. Decode and validate the canonical bot-origin record and regeneration chain.
    record = parse_marker(body)
    decision = record.get("decision")
    require(type(decision) is dict, "candidate origin decision is missing")
    origin_base_sha = record.get("baseSha")
    origin_head_sha = record.get("headSha")
    origin_manifest_blob = record.get("manifestBlob")
    run_id = record.get("runId")
    run_sha = record.get("runSha")
    decision_artifact_id = record.get("decisionArtifactId")
    require(record.get("schemaVersion") == 1
            and record.get("repository") == BUILD
            and record.get("repositoryId") == repo_id
            and record.get("appId") == APP["appId"]
            and record.get("botUserId") == APP["botUserId"]
            and sha(origin_base_sha) and sha(origin_head_sha) and sha(origin_manifest_blob)
            and positive(run_id) and positive(decision_artifact_id)
            and sha(run_sha) and type(record.get("runAttempt")) is int
            and record["runAttempt"] == 1,
            "candidate origin record does not bind central repository, commits or manifest blob")
    require(decision.get("schemaVersion") == 1
            and decision.get("status") == "candidate"
            and decision.get("releasePolicy") == "manual-only"
            and decision.get("extension") == extension
            and decision.get("candidateId") == parsed_branch.candidate_id
            and decision.get("branch") == parsed_branch.branch
            and decision.get("firstRelease") is not True,
            "candidate origin decision does not match extension, candidateId or branch")

    root_id = _root_candidate_id(decision)
    _verify_central_regeneration_chain(api, record, extension, root_id)

    # 3. Verify original protected Build schedule Run, jobs, upload step, artifacts & timestamps.
    run_path = f"{build}actions/runs/{run_id}"
    run = api(run_path)
    require(type(run) is dict and run.get("id") == run_id and run.get("event") == "schedule"
            and run.get("path") == WATCH and run.get("head_branch") == "main"
            and run.get("head_sha") == run_sha and run.get("run_attempt") == 1
            and run.get("status") == "completed" and run.get("conclusion") == "success"
            and all((run.get(key) or {}).get("id") == repo_id
                    and (run.get(key) or {}).get("full_name") == BUILD
                    for key in ("repository", "head_repository")),
            "original fleet-upstream-watch schedule run is invalid or did not succeed")
    if run_sha != target_main_sha:
        compare_run = api(f"{build}compare/{run_sha}...{target_main_sha}")
        require(type(compare_run) is dict and compare_run.get("status") == "ahead"
                and (compare_run.get("merge_base_commit") or {}).get("sha") == run_sha,
                "original Build Run SHA is outside target protected main history")

    jobs = inventory(api(f"{run_path}/attempts/1/jobs?per_page=100"), "jobs")
    scan = unique(jobs, "readonly-fleet")
    writer_suffix = f"Bind fleet candidate {extension}"
    writers = [job for job in jobs
               if job.get("name") == writer_suffix
               or (job.get("name") or "").endswith(" / " + writer_suffix)]
    require(len(writers) == 1, "central candidate writer job missing or ambiguous")
    writer = writers[0]
    for job in (scan, writer):
        require(job.get("run_id") == run_id and job.get("run_attempt") == 1
                and job.get("head_sha") == run_sha and job.get("status") == "completed"
                and job.get("conclusion") == "success",
                "central scan or writer job did not succeed")
    upload = unique(writer.get("steps") or [], UPLOAD_STEP)
    require(upload.get("status") == "completed" and upload.get("conclusion") == "success",
            "central writer did not upload origin evidence")

    artifacts = inventory(api(f"{run_path}/artifacts?per_page=100"), "artifacts")
    decision_art = unique(artifacts, f"candidate-decision-{extension}")
    expected_origin_name = artifact_name(BUILD, record, pr_number)
    origin_matches = [art for art in artifacts if art.get("name") == expected_origin_name]
    require(decision_art.get("id") == decision_artifact_id and len(origin_matches) == 1,
            "candidate-decision or candidate-origin-build artifact missing, ambiguous or mismatched")
    origin_art = origin_matches[0]
    for art in (decision_art, origin_art):
        wf = art.get("workflow_run") or {}
        require(positive(art.get("id")) and art.get("expired") is False
                and isinstance(art.get("digest"), str)
                and re.fullmatch(r"sha256:[0-9a-f]{64}", art["digest"]) is not None
                and type(art.get("size_in_bytes")) is int
                and 0 < art["size_in_bytes"] <= 262144
                and wf.get("id") == run_id and wf.get("repository_id") == repo_id
                and wf.get("head_repository_id") == repo_id
                and wf.get("head_branch") == "main" and wf.get("head_sha") == run_sha,
                "central origin or decision artifact is expired or unbound to original Run")

    when = scheduled.timestamp
    created = when(pr.get("created_at"))
    started = when(run.get("created_at"))
    require(started <= when(scan.get("completed_at")) <= when(decision_art.get("created_at"))
            <= when(writer.get("started_at")) <= created <= when(upload.get("started_at"))
            <= when(origin_art.get("created_at")) <= when(upload.get("completed_at"))
            <= when(writer.get("completed_at")) and created - started < timedelta(hours=3),
            "stale or unrelated central decision, proposal or writer timestamps")

    # 4. Verify the original bot commit is a strict manifest-only child of origin_base_sha.
    origin_commit = api(f"{build}commits/{origin_head_sha}")
    require(type(origin_commit) is dict and origin_commit.get("sha") == origin_head_sha,
            "original candidate commit missing or mismatched")
    origin_parents = [p.get("sha") for p in origin_commit.get("parents", []) if type(p) is dict]
    origin_files = origin_commit.get("files")
    require(origin_parents == [origin_base_sha]
            and type(origin_files) is list and len(origin_files) == 1
            and type(origin_files[0]) is dict
            and origin_files[0].get("filename") == manifest_path
            and origin_files[0].get("status") == "modified"
            and "previous_filename" not in origin_files[0]
            and origin_files[0].get("sha") == origin_manifest_blob,
            "original candidate commit is not a manifest-only child of baseSha")
    try:
        local_auth_central.evaluate_central_changes(
            [{"filename": manifest_path, "status": "modified"}],
            extension=extension, registered_extensions=registered_extensions,
            scope_mode="candidate_manifest")
    except local_auth_central.TicketRejected as exc:
        raise Denied("original candidate commit failed central scope check") from exc

    origin_manifest_src = api(f"{build}contents/{manifest_path}?ref={origin_head_sha}")
    require(type(origin_manifest_src) is dict
            and origin_manifest_src.get("sha") == origin_manifest_blob,
            "original candidate manifest blob differs")
    origin_manifest = contents.decode_json_file(origin_manifest_src, manifest_path)
    _verify_manifest_matches_decision(origin_manifest, decision, extension)

    # 5. Verify PR head commits (allowing owner-authored follow-up fixes, and manifest edits
    #    strictly bounded to existing non-license packaging expectedCount/requiredMatches adjustments).
    if pr_head_sha == origin_head_sha:
        require(origin_manifest_blob == expected_manifest_blob,
                "unmodified candidate PR manifest blob differs from target main")
    else:
        compare_head = api(f"{build}compare/{origin_head_sha}...{pr_head_sha}")
        require(type(compare_head) is dict and compare_head.get("status") == "ahead"
                and (compare_head.get("merge_base_commit") or {}).get("sha") == origin_head_sha,
                "PR head does not descend from the original bot candidate commit")
        pr_commits = api(f"{build}pulls/{pr_number}/commits?per_page=100")
        require(type(pr_commits) is list and 1 < len(pr_commits) < 100
                and all(type(c) is dict for c in pr_commits)
                and pr_commits[0].get("sha") == origin_head_sha
                and pr_commits[-1].get("sha") == pr_head_sha,
                "PR commit chain is truncated or does not start at the original bot commit")
        for follow_up in pr_commits[1:]:
            require(_is_owner_account(follow_up.get("author"), owner_login, owner_id),
                    "follow-up PR commit must be authored by the configured owner")
        pr_head_manifest_src = api(f"{build}contents/{manifest_path}?ref={pr_head_sha}")
        require(type(pr_head_manifest_src) is dict
                and pr_head_manifest_src.get("sha") == expected_manifest_blob,
                "PR head manifest blob differs from target main")
        if expected_manifest_blob != origin_manifest_blob:
            pr_head_manifest = contents.decode_json_file(pr_head_manifest_src, manifest_path)
            _verify_owner_manifest_packaging_adjustments(origin_manifest, pr_head_manifest)
            _verify_manifest_matches_decision(pr_head_manifest, decision, extension)

    # 6. Verify PR changed files preserve expected manifestBlob and touch no P5 or foreign extension paths.
    pr_files = api(f"{build}pulls/{pr_number}/files?per_page=100")
    require(type(pr_files) is list and 0 < len(pr_files) < 100
            and all(type(entry) is dict for entry in pr_files),
            "PR file list is empty, malformed or truncated")
    manifest_entries = [entry for entry in pr_files if entry.get("filename") == manifest_path]
    require(len(manifest_entries) == 1
            and manifest_entries[0].get("status") == "modified"
            and "previous_filename" not in manifest_entries[0]
            and manifest_entries[0].get("sha") == expected_manifest_blob,
            "PR files do not contain the exact expected manifest modification")
    if pr_head_sha == origin_head_sha:
        require(len(pr_files) == 1, "unmodified bot PR must touch only the extension manifest")
    else:
        for entry in pr_files:
            status = entry.get("status")
            require(isinstance(status, str) and status in local_auth_central.CHANGE_STATUSES
                    and status != "changed", "PR contains disallowed file status or typechange")
            check_paths = [entry.get("filename")]
            if "previous_filename" in entry and entry["previous_filename"] is not None:
                check_paths.append(entry["previous_filename"])
            for path in check_paths:
                try:
                    kind, ext_name = local_auth_central.classify_central_path(path)
                except local_auth_central.TicketRejected as exc:
                    raise Denied("PR contains invalid path") from exc
                require(kind != "P5", "PR follow-up commits may not modify P5-protected paths")
                require(kind != "P1" or ext_name == extension,
                        "PR follow-up commits may not modify another extension")

    # 7. Verify GitHub merge commit preserved pr_head_sha (via 2-parent merge commit or exact
    #    1-parent squash-merge file/blob parity), bind full extensions/<ext> Git tree entry
    #    (mode + object ID) across PR head, merge commit, and target_main_sha, and require
    #    unforgeable owner verification for any follow-up commits.
    merge_commit = api(f"{build}commits/{merge_commit_sha}")
    require(type(merge_commit) is dict and merge_commit.get("sha") == merge_commit_sha,
            "merge commit missing or mismatched")
    merge_parents = [p.get("sha") for p in merge_commit.get("parents", []) if type(p) is dict]
    if len(merge_parents) == 2:
        require(merge_parents[1] == pr_head_sha,
                "candidate PR must land via a merge commit whose second parent is PR head")
    elif len(merge_parents) == 1:
        require(sha(merge_parents[0]),
                "candidate PR squash merge commit has invalid parent SHA")
        require(_normalized_commit_files(merge_commit.get("files"), local_auth_central.CHANGE_STATUSES)
                == _normalized_commit_files(pr_files, local_auth_central.CHANGE_STATUSES),
                "candidate PR squash merge commit files or blob SHAs differ from PR files")
    else:
        raise Denied("candidate PR must land via a 2-parent merge commit or verified 1-parent squash commit")

    tree_cache = {}
    pr_head_inputs = _build_input_tree_entries(
        api, build, pr_head_sha, extension,
        commit_obj=origin_commit if pr_head_sha == origin_head_sha else None,
        tree_cache=tree_cache)
    merge_inputs = _build_input_tree_entries(
        api, build, merge_commit_sha, extension, commit_obj=merge_commit,
        tree_cache=tree_cache)
    require(pr_head_inputs == merge_inputs,
            "candidate build input Git tree entries differ between PR head and merge commit")
    target_inputs = (merge_inputs if target_main_sha == merge_commit_sha
                     else _build_input_tree_entries(
                         api, build, target_main_sha, extension, tree_cache=tree_cache))
    require(merge_inputs == target_inputs,
            "candidate build input Git tree entries drifted between merge commit and target main")

    if pr_head_sha != origin_head_sha:
        _verify_owner_followup_attestation(
            api, build,
            extension=extension,
            pr_number=pr_number,
            pr_head_sha=pr_head_sha,
            extension_tree_sha=pr_head_inputs[0][2],
            owner_login=owner_login,
            owner_id=owner_id,
        )

    merge_manifest_src = api(f"{build}contents/{manifest_path}?ref={merge_commit_sha}")
    require(type(merge_manifest_src) is dict
            and merge_manifest_src.get("sha") == expected_manifest_blob,
            "merge commit manifest blob differs from target main")
    if merge_commit_sha != target_main_sha:
        compare_merge = api(f"{build}compare/{merge_commit_sha}...{target_main_sha}")
        require(type(compare_merge) is dict and compare_merge.get("status") == "ahead"
                and (compare_merge.get("merge_base_commit") or {}).get("sha") == merge_commit_sha,
                "candidate PR merge commit is not an ancestor of target main SHA")

    return {
        "pullRequestNumber": pr_number,
        "candidateId": parsed_branch.candidate_id,
        "branch": parsed_branch.branch,
        "originRunId": run_id,
        "originRunAttempt": 1,
        "originRunSha": run_sha,
        "decisionArtifactId": decision_artifact_id,
        "originArtifactId": origin_art["id"],
        "originArtifactName": expected_origin_name,
        "originArtifactDigest": origin_art["digest"],
        "originBaseSha": origin_base_sha,
        "originHeadSha": origin_head_sha,
        "prHeadSha": pr_head_sha,
        "originManifestBlob": origin_manifest_blob,
        "manifestBlob": expected_manifest_blob,
        "mergeCommitSha": merge_commit_sha,
        "mergedAt": pr["merged_at"],
    }
