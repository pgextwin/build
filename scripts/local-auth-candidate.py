#!/usr/bin/env python3
"""Derive and authorize a local-auth candidate from protected GitHub state."""
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
from urllib.error import HTTPError
from urllib.parse import quote

import candidate_branch
import fleet_candidate_origin
import github_contents
import upstream_source


def load_script(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


candidate = load_script("candidate-update")
fleet = load_script("fleet-control")
release_identity = load_script("fleet-release-identity")
live = importlib.import_module("local-auth-live")
local_auth_central = load_script("local_auth_central")
verifier = live.verifier
ROOT = Path(__file__).resolve().parents[1]
API = "https://api.github.com/repos/"
BUILD = "pgextwin/build"
WATCH_WORKFLOW = ".github/workflows/fleet-upstream-watch.yml"
AUTHORITY = "metadata/local-candidate-authority.json"
MANIFEST = "metadata/automation-fleet.json"
EXTENSION = "config/extension.json"
LEGACY_WATCH = "config/update-watch.json"
LIFECYCLE = "metadata/postgresql.json"
REPOSITORY = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
PGTAP_LICENSE_HEADING = re.compile(rb"(?m)^Copyright and License\n-+\n\n")


def need(condition, code):
    if not condition:
        raise verifier.TicketRejected(code)


def file_at(fetch, repository, path, sha):
    need(type(path) is str and path and all(
        part not in ("", ".", "..") for part in path.split("/"))
        and not PurePosixPath(path).is_absolute(), "INVALID_REPOSITORY_PATH")
    return fetch(f"{API}{repository}/contents/{quote(path, safe='/')}?ref={sha}")


def protected_sha(fetch, repository):
    branch = fetch(API + repository + "/branches/main")
    sha = branch["commit"]["sha"]
    verifier._hex(sha, 40, "INVALID_MAIN_SHA")
    need(branch.get("name") == "main" and branch.get("protected") is True, "MAIN_NOT_PROTECTED")
    return sha


def load_authority(fetch):
    central = protected_sha(fetch, BUILD)
    policy = github_contents.decode_json_file(file_at(fetch, BUILD, AUTHORITY, central), AUTHORITY)
    return central, policy


def enforce_policy(policy, now):
    need(policy.get("mode") != "DENY", "DENY_MODE")
    need(policy.get("mode") == "ENFORCE", "MODE_NOT_IMPLEMENTED")
    need(policy.get("issuerKeyId") == live.ISSUER_KEY_ID
         and policy.get("targetSet") == {"path": MANIFEST, "schemaVersion": 1},
         "INVALID_POLICY")
    verifier._policy_key({"policyEpoch": policy["policyEpoch"],
                          "issuerKeyId": policy["issuerKeyId"]}, policy, now)


def build_matrix(extension, now):
    with TemporaryDirectory() as directory:
        config = Path(directory) / "extension.json"
        output = Path(directory) / "outputs"
        config.write_bytes(verifier.canonical_json(extension))
        result = subprocess.run(
            ["pwsh", "-NoProfile", "-NonInteractive", "-File", str(ROOT / "scripts/resolve-matrix.ps1"),
             "-ExtensionConfigPath", str(config), "-PostgreSqlConfigPath", str(ROOT / LIFECYCLE),
             "-EffectiveDate", now.date().isoformat()],
            env=dict(os.environ, GITHUB_OUTPUT=str(output)), capture_output=True, timeout=45)
        need(result.returncode == 0, "MATRIX_RESOLUTION_FAILED")
        outputs = dict(line.split("=", 1) for line in output.read_text().splitlines())
    return outputs["verify_upstream_license"], json.loads(outputs["matrix"])["include"]


def versioned_sources(extension, repository, target_sha, fetch, now, *, extension_name=None):
    is_central = repository == BUILD
    if is_central:
        ext_name = extension.get("name") if extension_name is None else extension_name
        need(local_auth_central.valid_extension_name(ext_name), "INVALID_CENTRAL_EXTENSION")
    else:
        need(extension_name is None, "INVALID_CENTRAL_EXTENSION")
        ext_name = None
    upstream_host = upstream_source.upstream_host(extension["upstream"])
    upstream = extension["upstream"]["repository"]
    need(REPOSITORY.fullmatch(upstream), "INVALID_UPSTREAM_REPOSITORY")
    # Uniform licenses and common unchanged source pins often share blobs.
    blobs = {}

    def license_at(repo, path, sha, *, repo_host=upstream_source.DEFAULT_HOST):
        identity = (repo_host, repo, path, sha)
        if identity not in blobs:
            if repo_host == upstream_source.DEFAULT_HOST:
                blobs[identity] = github_contents.decode_file(file_at(fetch, repo, path, sha), path)
            else:
                need(type(path) is str and path and all(
                    part not in ("", ".", "..") for part in path.split("/"))
                    and not PurePosixPath(path).is_absolute(), "INVALID_REPOSITORY_PATH")
                blobs[identity] = upstream_source.fetch_file_bytes(repo_host, repo, path, sha, fetch)
        return blobs[identity]

    def repo_license_path(local):
        need(type(local) is str and local, "INVALID_REPOSITORY_PATH")
        return f"extensions/{ext_name}/{local}" if is_central else local

    verify, matrix = build_matrix(extension, now)
    pgtap_readme_license = (verify == "false" and repository == "pgextwin/pgtap"
                            and upstream == "theory/pgtap")
    need(verify == "true" or pgtap_readme_license, "LICENSE_VERIFICATION_REQUIRED")
    sources = []
    for entry in matrix:
        commit = entry["upstreamCommit"]
        verifier._hex(commit, 40, "INVALID_UPSTREAM_COMMIT")
        licenses = []
        upstream_licenses = 0
        for mapping in entry["licenseFiles"]:
            origin = mapping.get("origin")
            if origin is None:
                local, original = mapping["repositoryPath"], mapping["upstreamPath"]
                raw = license_at(upstream, original, commit, repo_host=upstream_host)
                if pgtap_readme_license:
                    need((local, original) == ("LICENSE", "README.md"), "INVALID_PGTAP_LICENSE_MAPPING")
                    sections = PGTAP_LICENSE_HEADING.split(raw)
                    need(len(sections) == 2, "INVALID_PGTAP_LICENSE_SECTION")
                    # pgTap places the complete license at the end of README.md.
                    raw = sections[1]
                elif "upstreamStartMarker" in mapping:
                    marker = mapping["upstreamStartMarker"]
                    need(type(marker) is str and marker, "INVALID_LICENSE_START_MARKER")
                    offset = raw.find(marker.encode("utf-8"))
                    need(offset >= 0, "VERSIONED_LICENSE_MISMATCH")
                    raw = raw[offset:]
                need(raw == license_at(repository, repo_license_path(local), target_sha),
                     "VERSIONED_LICENSE_MISMATCH")
                licenses.append(dict(mapping, sha256=hashlib.sha256(raw).hexdigest()))
                upstream_licenses += 1
            elif origin in ("packaging", "build"):
                expected = mapping.get("sha256")
                verifier._hex(expected, 64, "INVALID_LICENSE_SHA256")
                raw = license_at(repository, repo_license_path(mapping["repositoryPath"]), target_sha)
                need(hashlib.sha256(raw).hexdigest() == expected, "VERSIONED_LICENSE_MISMATCH")
                licenses.append(dict(mapping, sha256=expected))
            else:
                raise verifier.TicketRejected("INVALID_LICENSE_ORIGIN")
        need(licenses and upstream_licenses >= 1, "MISSING_VERSIONED_LICENSE")
        sources.append({"major": entry["major"], "ref": entry["upstreamRef"],
                        "version": entry["upstreamVersion"], "commit": commit,
                        "licenses": licenses})
    need(sources, "MISSING_VERSIONED_SOURCES")
    return sources


def _require_fleet_candidate_allowed(registry, extension_obj, watch):
    candidate_policy = candidate.publication_policy.load_candidate_policy(ROOT)
    allowed, _ = fleet.decide(registry, "pgextwin/" + extension_obj["name"], extension_obj, watch,
                              "candidate", candidate_policy)
    need(allowed, "CANDIDATE_DISABLED")
    return candidate_policy


def prepare(repository, target_sha, consumer_run_id, *, fetch=candidate.api, now=None,
            extension=None, registered_extensions=None, changes=None):
    is_central = repository == BUILD
    if now is None or not is_central and not now:
        now = datetime.now(timezone.utc)
    central, policy = load_authority(fetch)
    if is_central:
        local_auth_central.validate_policy(policy, now)
    enforce_policy(policy, now)
    if is_central:
        need(local_auth_central.valid_extension_name(extension), "INVALID_CENTRAL_EXTENSION")
    else:
        need(extension is None, "INVALID_CENTRAL_EXTENSION")
    need(candidate.execute("git", "-C", str(ROOT), "rev-parse", "HEAD") == central,
         "CENTRAL_CHECKOUT_CHANGED")
    registry_file = file_at(fetch, BUILD, MANIFEST, central)
    registry = github_contents.decode_json_file(registry_file, MANIFEST)
    entries = fleet.validate(registry)
    if not is_central:
        need(repository in entries and entries[repository]["candidateEnabled"] is True,
             "REPO_NOT_IN_FLEET")
    if is_central:
        manifest_path = f"extensions/{extension}/extension.json"
        registered = (local_auth_central.registered_extensions(entries) if registered_extensions is None
                      else registered_extensions)
        local_auth_central.need(
            isinstance(registered, (set, frozenset)) and extension in registered
            and all(isinstance(name, str) for name in registered), "EXTENSION_NOT_REGISTERED")
        planned_changes = [{"filename": manifest_path, "status": "modified"}] if changes is None else changes
        local_auth_central.evaluate_central_changes(
            planned_changes, extension=extension, registered_extensions=registered)
    need(protected_sha(fetch, repository) == target_sha, "TARGET_MAIN_CHANGED")
    repo = fetch(API + repository)
    need(repo.get("full_name") == repository and repo.get("default_branch") == "main",
         "TARGET_REPOSITORY_MISMATCH")
    verifier._positive_integer(repo["id"], "TARGET_REPOSITORY_MISMATCH")
    verifier._positive_integer(consumer_run_id, "INVALID_CONSUMER_RUN")
    run = fetch(f"{API}{BUILD}/actions/runs/{consumer_run_id}")
    consumer_run_is_live = run.get("status") == "in_progress"
    if run.get("status") == "completed" and run.get("conclusion") == "success":
        updated_at = run.get("updated_at")
        try:
            completed_at = datetime.fromisoformat(updated_at.replace("Z", "+00:00"))
        except (AttributeError, TypeError, ValueError):
            completed_at = None
        if completed_at is not None and completed_at.tzinfo is not None:
            age = now - completed_at
            consumer_run_is_live = timedelta(minutes=-5) <= age <= timedelta(minutes=30)
    need(run.get("id") == consumer_run_id and run.get("head_sha") == central
         and run.get("head_branch") == "main" and run.get("event") == "schedule"
         and run.get("path") == WATCH_WORKFLOW and run.get("run_attempt") == 1
         and consumer_run_is_live
         and run.get("repository", {}).get("full_name") == BUILD
         and run.get("head_repository", {}).get("full_name") == BUILD, "INVALID_CONSUMER_RUN")

    legacy_watch = None
    if is_central:
        manifest_file = file_at(fetch, repository, manifest_path, target_sha)
        extension_obj = github_contents.decode_json_file(manifest_file, manifest_path)
        need(extension_obj.get("name") == extension, "INVALID_CENTRAL_EXTENSION")
    else:
        extension_obj = github_contents.decode_json_file(
            file_at(fetch, repository, EXTENSION, target_sha), EXTENSION)
        try:
            legacy_watch = github_contents.decode_json_file(
                file_at(fetch, repository, LEGACY_WATCH, target_sha), LEGACY_WATCH)
        except candidate.WatchError as exc:
            if not isinstance(exc.__cause__, HTTPError) or exc.__cause__.code != 404:
                raise
    watch = candidate.resolve_watch(extension_obj, legacy_watch)
    branch_style = candidate_branch.branch_style_for_repository(repository, extension_obj["name"])
    candidate_policy = _require_fleet_candidate_allowed(registry, extension_obj, watch)
    plan = candidate.plan(extension_obj, watch, candidate_policy, fetch=fetch,
                          lifecycle=candidate.read(ROOT / LIFECYCLE), branch_style=branch_style)
    plan = candidate.resolve_candidate(
        plan, repository, fetch=fetch, expected_writer=candidate.central_writer())
    need(plan["status"] == "candidate" and plan["updates"] and all(
        not update["pinOnly"] and not update["initialOnly"] for update in plan["updates"]),
        "STABLE_UPDATE_REQUIRED")
    if is_central:
        local_auth_central.enforce_central_candidate(
            policy=policy, repository=repository, extension=extension, registered_extensions=registered,
            branch=plan["branch"], expected_candidate_id=plan["candidateId"], changes=planned_changes, now=now,
            allow_legacy_reuse=candidate_branch.parse_branch(
                plan["branch"], expected_extension=extension).style == "legacy")
    updated = candidate.apply(extension_obj, plan, pin_remaining=True, fetch=fetch)
    sources = versioned_sources(updated, repository, target_sha, fetch, now,
                                extension_name=extension if is_central else None)
    need(protected_sha(fetch, repository) == target_sha and protected_sha(fetch, BUILD) == central,
         "PROTECTED_MAIN_CHANGED")
    inputs = {
        "operation": "candidate", "consumerRunId": consumer_run_id,
        "repository": repository, "plan": {k: v for k, v in plan.items() if k != "detectedAt"},
        "sources": sources,
    }
    if is_central:
        inputs["centralScope"] = local_auth_central.central_scope(extension, plan["branch"])
    bindings = {
        "operation": "candidate", "repository": repository, "repositoryId": repo["id"],
        "targetMainSha": target_sha, "policySha": central, "centralMainSha": central,
        "verifierSha": central, "manifestBlob": (manifest_file if is_central else registry_file)["sha"],
        "upstreamSourcesSha256": hashlib.sha256(verifier.canonical_json(sources)).hexdigest(),
        "issuerKeyId": policy["issuerKeyId"], "policyEpoch": policy["policyEpoch"],
    }
    return policy, frozenset(entries), bindings, verifier.canonical_json(inputs)


def authorize(ticket, inputs, issuance, prepared, *, now, api=live.github_get, changes=None):
    policy, repositories, expected, fresh_inputs = prepared
    is_central = expected.get("repository") == BUILD or changes is not None
    if is_central:
        local_auth_central.validate_policy(policy, now, ticket if type(ticket) is dict else None)
    enforce_policy(policy, now)
    if is_central:
        try:
            inputs_obj = verifier._parse_json(fresh_inputs.decode("utf-8"), verifier.MAX_INPUTS_BYTES)
        except (AttributeError, UnicodeError, TypeError, verifier.TicketRejected) as exc:
            raise verifier.TicketRejected(local_auth_central.BINDING_MISMATCH) from exc
        plan = inputs_obj.get("plan") if type(inputs_obj) is dict else None
        need(type(plan) is dict, local_auth_central.BINDING_MISMATCH)
        extension = plan.get("extension")
        candidate_id = plan.get("candidateId") or ""
        central_changes = (
            [{"filename": f"extensions/{extension}/extension.json", "status": "modified"}]
            if changes is None else changes
        )
        registered = local_auth_central.registered_extensions(repositories)
        local_auth_central.enforce_central_candidate(
            policy=policy, now=now, repository=expected.get("repository"), extension=extension,
            registered_extensions=registered, branch=plan.get("branch"),
            expected_candidate_id=candidate_id, changes=central_changes)
    verified_repositories = repositories | {BUILD} if is_central else repositories
    evidence = live.verify_live_binding(
        ticket, inputs, policy, verified_repositories, now, issuance_policy=issuance, api=api)
    need(all(ticket.get(field) == value for field, value in expected.items())
         and inputs == fresh_inputs, "CANDIDATE_BINDING_MISMATCH")
    if is_central:
        auth_binding = {"ticket": ticket, "inputs_obj": inputs_obj, "live_evidence": evidence,
                        # prepare verified this consumer Run against protected main.
                        "consumer_run_id": inputs_obj.get("consumerRunId")}
        central_evidence = local_auth_central.enforce_central_candidate(
            policy=policy, now=now, repository=ticket["repository"], extension=extension,
            registered_extensions=registered, branch=plan["branch"], expected_candidate_id=candidate_id,
            changes=central_changes, auth_binding=auth_binding, require_binding=True)
        return dict(evidence, status="AUTHORIZED_CANDIDATE", authorized=True,
                    centralEvidence=central_evidence, centralBinding=auth_binding)
    return dict(evidence, status="AUTHORIZED_CANDIDATE", authorized=True)




def _verify_owner_initial_comment(fetch, extension, target_sha, owner_comment_id, now):
    return _verify_owner_comment(fetch, owner_comment_id, now,
                                 local_auth_central.initial_command(extension, target_sha), "INITIAL")


def _verify_owner_comment(fetch, owner_comment_id, now, expected_command, kind):
    invalid = f"INVALID_{kind}_ANCHOR"
    verifier._positive_integer(owner_comment_id, invalid)
    issue = fetch(f"{API}{BUILD}/issues/{local_auth_central.INITIAL_ANCHOR_ISSUE}")
    need(isinstance(issue, dict)
         and type(issue.get("number")) is int
         and issue["number"] == local_auth_central.INITIAL_ANCHOR_ISSUE
         and issue.get("state") == "open"
         and "pull_request" not in issue, invalid)
    comment = fetch(f"{API}{BUILD}/issues/comments/{owner_comment_id}")
    need(isinstance(comment, dict)
         and type(comment.get("id")) is int and comment["id"] == owner_comment_id
         and comment.get("issue_url") == f"{API}{BUILD}/issues/{local_auth_central.INITIAL_ANCHOR_ISSUE}",
         invalid)
    user = comment.get("user")
    need(isinstance(user, dict)
         and user.get("login") == local_auth_central.INITIAL_ANCHOR_OWNER
         and type(user.get("id")) is int and user["id"] == local_auth_central.INITIAL_ANCHOR_OWNER_ID
         and user.get("type") == "User", f"{kind}_ANCHOR_UNAUTHORIZED")
    created_at, updated_at = comment.get("created_at"), comment.get("updated_at")
    need(isinstance(created_at, str) and created_at == updated_at, f"{kind}_ANCHOR_EDITED")
    created = verifier._timestamp(created_at, invalid)
    age = now - created
    need(-local_auth_central.INITIAL_ANCHOR_FUTURE_SKEW <= age <= local_auth_central.INITIAL_ANCHOR_MAX_AGE,
         f"{kind}_ANCHOR_STALE")
    need(comment.get("body") == expected_command, invalid)
    return {
        "kind": local_auth_central.INITIAL_ANCHOR_KIND,
        "issueNumber": local_auth_central.INITIAL_ANCHOR_ISSUE,
        "commentId": owner_comment_id,
        "actorLogin": local_auth_central.INITIAL_ANCHOR_OWNER,
        "actorId": local_auth_central.INITIAL_ANCHOR_OWNER_ID,
        "createdAt": created_at,
        "command": expected_command,
    }


def prepare_initial(repository, target_sha, owner_comment_id, *, fetch=candidate.api, now=None,
                    extension=None, registered_extensions=None):
    """Prepare Path B (initial-central) ticket bindings anchored by an owner Issue #311 command."""
    return _prepare_central_owner(repository, target_sha, owner_comment_id, fetch=fetch, now=now,
                                  extension=extension, registered_extensions=registered_extensions)


def prepare_repackaging(repository, target_sha, owner_comment_id, prior_tag, new_tag, *,
                        fetch=candidate.api, now=None, extension=None):
    """Derive central repackaging bindings from the owner comment and the prior release."""
    command = local_auth_central.repackaging_command(extension, target_sha, prior_tag, new_tag)
    return _prepare_central_owner(repository, target_sha, owner_comment_id, fetch=fetch, now=now,
                                  extension=extension, repackaging=(command, prior_tag, new_tag))


def _require_repackaging_tag_absent(fetch, tag):
    for path in local_auth_central.repackaging_tag_paths(tag):
        try:
            fetch("https://api.github.com/" + path)
        except (HTTPError, candidate.WatchError) as exc:
            error = exc.__cause__ if isinstance(exc, candidate.WatchError) else exc
            if isinstance(error, HTTPError) and error.code == 404:
                continue
            raise
        raise verifier.TicketRejected("REPACKAGING_TARGET_ALREADY_EXISTS")


def _prepare_central_owner(repository, target_sha, owner_comment_id, *, fetch, now,
                           extension, registered_extensions=None, repackaging=None):
    if now is None:
        now = datetime.now(timezone.utc)
    need(repository == BUILD, "CENTRAL_REPOSITORY_MISMATCH")
    need(local_auth_central.valid_extension_name(extension), "INVALID_CENTRAL_EXTENSION")
    verifier._hex(target_sha, 40, "INVALID_MAIN_SHA")
    central, policy = load_authority(fetch)
    local_auth_central.validate_policy(policy, now)
    enforce_policy(policy, now)
    need(candidate.execute("git", "-C", str(ROOT), "rev-parse", "HEAD") == central,
         "CENTRAL_CHECKOUT_CHANGED")
    registry_file = file_at(fetch, BUILD, MANIFEST, central)
    registry = github_contents.decode_json_file(registry_file, MANIFEST)
    entries = fleet.validate(registry)
    registered = (local_auth_central.registered_extensions(entries) if registered_extensions is None
                  else registered_extensions)
    local_auth_central.need(
        isinstance(registered, (set, frozenset)) and extension in registered
        and all(isinstance(name, str) for name in registered), "EXTENSION_NOT_REGISTERED")
    need(protected_sha(fetch, BUILD) == target_sha and target_sha == central, "TARGET_MAIN_CHANGED")
    repo = fetch(API + BUILD)
    need(repo.get("full_name") == BUILD and repo.get("default_branch") == "main",
         "TARGET_REPOSITORY_MISMATCH")
    verifier._positive_integer(repo["id"], "TARGET_REPOSITORY_MISMATCH")

    if repackaging is None:
        # Initial publication requires that the extension has no central release tags.
        existing_tags = fetch(f"{API}{BUILD}/git/matching-refs/tags/{quote(extension, safe='')}/")
        need(isinstance(existing_tags, list), "INITIAL_TAG_CHECK_FAILED")
        need(len(existing_tags) == 0, "INITIAL_RELEASE_ALREADY_EXISTS")
        anchor = _verify_owner_initial_comment(fetch, extension, target_sha, owner_comment_id, now)
        mode = local_auth_central.INITIAL_ISSUANCE_MODE
        anchor_key = "initialAnchor"
        scope = local_auth_central.central_initial_scope(extension)
    else:
        need(repo.get("private") is False, "TARGET_REPOSITORY_MISMATCH")
        command, prior_tag, new_tag = repackaging
        anchor = _verify_owner_comment(fetch, owner_comment_id, now, command, "REPACKAGING")
        mode = local_auth_central.REPACKAGING_ISSUANCE_MODE
        anchor_key = "repackagingAnchor"
        scope = local_auth_central.central_repackaging_scope(extension)
    manifest_path = f"extensions/{extension}/extension.json"
    manifest_file = file_at(fetch, BUILD, manifest_path, target_sha)
    extension_obj = github_contents.decode_json_file(manifest_file, manifest_path)
    need(extension_obj.get("name") == extension, "INVALID_CENTRAL_EXTENSION")
    watch = candidate.resolve_watch(extension_obj, None)
    _require_fleet_candidate_allowed(registry, extension_obj, watch)
    need(isinstance(extension_obj.get("license"), dict)
         and extension_obj["license"].get("verifyAgainstUpstream") is True,
         "LICENSE_VERIFICATION_REQUIRED")
    if repackaging is None:
        local_auth_central.enforce_central_initial(
            policy=policy, repository=BUILD, extension=extension,
            registered_extensions=registered, target_sha=target_sha, now=now)
        release = {}
    else:
        release = local_auth_central.verify_repackaging_prior(
            lambda path: fetch("https://api.github.com/" + path), extension_obj, prior_tag, new_tag)
    sources = versioned_sources(extension_obj, BUILD, target_sha, fetch, now,
                                extension_name=extension)
    if repackaging is not None:
        _require_repackaging_tag_absent(fetch, new_tag)
    need(protected_sha(fetch, BUILD) == central, "PROTECTED_MAIN_CHANGED")
    inputs = {
        "operation": "candidate",
        "issuanceMode": mode,
        "repository": BUILD,
        "extension": extension,
        "targetMainSha": target_sha,
        anchor_key: anchor,
        "sources": sources,
        "centralScope": scope,
    }
    bindings = {
        "operation": "candidate", "repository": BUILD, "repositoryId": repo["id"],
        "targetMainSha": target_sha, "policySha": central, "centralMainSha": central,
        "verifierSha": central, "manifestBlob": manifest_file["sha"],
        "upstreamSourcesSha256": hashlib.sha256(verifier.canonical_json(sources)).hexdigest(),
        "issuerKeyId": policy["issuerKeyId"], "policyEpoch": policy["policyEpoch"],
    }
    anchor_record = {
        "mode": mode,
        "repository": BUILD,
        "extension": extension,
        "targetMainSha": target_sha,
        "ownerCommentId": owner_comment_id,
        "commentCreatedAt": anchor["createdAt"],
        "policyEpoch": policy["policyEpoch"],
    }
    if repackaging is not None:
        inputs["repackaging"] = release
        anchor_record.update(release, command=anchor["command"])
    return policy, frozenset(entries), bindings, verifier.canonical_json(inputs), anchor_record


def _verify_owner_merged_candidate_comment(fetch, extension, pr_number, target_sha,
                                           owner_comment_id, now):
    verifier._positive_integer(owner_comment_id, "INVALID_MERGED_CANDIDATE_ANCHOR")
    verifier._positive_integer(pr_number, "INVALID_MERGED_CANDIDATE_PR")
    issue = fetch(f"{API}{BUILD}/issues/{local_auth_central.INITIAL_ANCHOR_ISSUE}")
    need(isinstance(issue, dict)
         and type(issue.get("number")) is int
         and issue["number"] == local_auth_central.INITIAL_ANCHOR_ISSUE
         and issue.get("state") == "open"
         and "pull_request" not in issue, "INVALID_MERGED_CANDIDATE_ANCHOR")
    comment = fetch(f"{API}{BUILD}/issues/comments/{owner_comment_id}")
    need(isinstance(comment, dict)
         and type(comment.get("id")) is int and comment["id"] == owner_comment_id
         and comment.get("issue_url") == f"{API}{BUILD}/issues/{local_auth_central.INITIAL_ANCHOR_ISSUE}",
         "INVALID_MERGED_CANDIDATE_ANCHOR")
    user = comment.get("user")
    need(isinstance(user, dict)
         and user.get("login") == local_auth_central.INITIAL_ANCHOR_OWNER
         and type(user.get("id")) is int and user["id"] == local_auth_central.INITIAL_ANCHOR_OWNER_ID
         and user.get("type") == "User", "MERGED_CANDIDATE_ANCHOR_UNAUTHORIZED")
    created_at, updated_at = comment.get("created_at"), comment.get("updated_at")
    need(isinstance(created_at, str) and created_at == updated_at, "MERGED_CANDIDATE_ANCHOR_EDITED")
    created = verifier._timestamp(created_at, "INVALID_MERGED_CANDIDATE_ANCHOR")
    age = now - created
    need(-local_auth_central.INITIAL_ANCHOR_FUTURE_SKEW <= age <= local_auth_central.INITIAL_ANCHOR_MAX_AGE,
         "MERGED_CANDIDATE_ANCHOR_STALE")
    expected_command = local_auth_central.merged_candidate_command(extension, pr_number, target_sha)
    need(comment.get("body") == expected_command, "INVALID_MERGED_CANDIDATE_ANCHOR")
    return {
        "kind": local_auth_central.INITIAL_ANCHOR_KIND,
        "issueNumber": local_auth_central.INITIAL_ANCHOR_ISSUE,
        "commentId": owner_comment_id,
        "actorLogin": local_auth_central.INITIAL_ANCHOR_OWNER,
        "actorId": local_auth_central.INITIAL_ANCHOR_OWNER_ID,
        "createdAt": created_at,
        "command": expected_command,
    }


def prepare_merged_candidate(repository, target_sha, owner_comment_id, candidate_pr_number, *,
                             fetch=candidate.api, now=None, extension=None,
                             registered_extensions=None):
    """Prepare Path A v2 (merged-candidate) ticket bindings anchored by Issue #311 and bot origin."""
    if now is None:
        now = datetime.now(timezone.utc)
    need(repository == BUILD, "CENTRAL_REPOSITORY_MISMATCH")
    need(local_auth_central.valid_extension_name(extension), "INVALID_CENTRAL_EXTENSION")
    verifier._hex(target_sha, 40, "INVALID_MAIN_SHA")
    verifier._positive_integer(owner_comment_id, "INVALID_MERGED_CANDIDATE_ANCHOR")
    verifier._positive_integer(candidate_pr_number, "INVALID_MERGED_CANDIDATE_PR")
    central, policy = load_authority(fetch)
    local_auth_central.validate_policy(policy, now)
    enforce_policy(policy, now)
    need(candidate.execute("git", "-C", str(ROOT), "rev-parse", "HEAD") == central,
         "CENTRAL_CHECKOUT_CHANGED")
    registry_file = file_at(fetch, BUILD, MANIFEST, central)
    registry = github_contents.decode_json_file(registry_file, MANIFEST)
    entries = fleet.validate(registry)
    registered = (local_auth_central.registered_extensions(entries) if registered_extensions is None
                  else registered_extensions)
    local_auth_central.need(
        isinstance(registered, (set, frozenset)) and extension in registered
        and all(isinstance(name, str) for name in registered), "EXTENSION_NOT_REGISTERED")
    need(protected_sha(fetch, BUILD) == target_sha and target_sha == central, "TARGET_MAIN_CHANGED")
    repo = fetch(API + BUILD)
    need(repo.get("full_name") == BUILD and repo.get("default_branch") == "main",
         "TARGET_REPOSITORY_MISMATCH")
    verifier._positive_integer(repo["id"], "TARGET_REPOSITORY_MISMATCH")

    anchor = _verify_owner_merged_candidate_comment(
        fetch, extension, candidate_pr_number, target_sha, owner_comment_id, now)
    manifest_path = f"extensions/{extension}/extension.json"
    manifest_file = file_at(fetch, BUILD, manifest_path, target_sha)
    extension_obj = github_contents.decode_json_file(manifest_file, manifest_path)
    need(extension_obj.get("name") == extension, "INVALID_CENTRAL_EXTENSION")
    watch = candidate.resolve_watch(extension_obj, None)
    _require_fleet_candidate_allowed(registry, extension_obj, watch)
    need(isinstance(extension_obj.get("license"), dict)
         and extension_obj["license"].get("verifyAgainstUpstream") is True,
         "LICENSE_VERIFICATION_REQUIRED")

    # Tag-stem non-existence guard: refuse if any central release tag for this version already exists.
    try:
        stem = release_identity.tag_stem(extension_obj, require_pins=True)
    except (release_identity.Denied, ValueError, KeyError, TypeError) as exc:
        raise verifier.TicketRejected("MERGED_TAG_CHECK_FAILED") from exc
    existing_tags = fetch(
        f"{API}{BUILD}/git/matching-refs/tags/{quote(extension, safe='')}/{quote(stem, safe='')}-"
    )
    need(isinstance(existing_tags, list), "MERGED_TAG_CHECK_FAILED")
    need(len(existing_tags) == 0, "MERGED_RELEASE_ALREADY_EXISTS")

    try:
        merged_candidate = fleet_candidate_origin.verify_central_merged_candidate(
            lambda path: fetch("https://api.github.com/" + path),
            extension=extension,
            pr_number=candidate_pr_number,
            target_main_sha=target_sha,
            expected_manifest_blob=manifest_file["sha"],
            registered_extensions=registered,
        )
    except (fleet_candidate_origin.Denied, ValueError, KeyError, TypeError) as exc:
        raise verifier.TicketRejected("MERGED_CANDIDATE_ORIGIN_DENIED") from exc

    local_auth_central.validate_merged_candidate_descriptor(
        merged_candidate, extension=extension, manifest_blob=manifest_file["sha"],
        code="MERGED_CANDIDATE_ORIGIN_DENIED")
    local_auth_central.enforce_central_merged_candidate(
        policy=policy, repository=BUILD, extension=extension,
        registered_extensions=registered, target_sha=target_sha, now=now)
    sources = versioned_sources(extension_obj, BUILD, target_sha, fetch, now,
                                extension_name=extension)
    need(protected_sha(fetch, BUILD) == central, "PROTECTED_MAIN_CHANGED")
    inputs = {
        "operation": "candidate",
        "issuanceMode": local_auth_central.MERGED_CANDIDATE_ISSUANCE_MODE,
        "repository": BUILD,
        "extension": extension,
        "targetMainSha": target_sha,
        "mergedAnchor": anchor,
        "mergedCandidate": merged_candidate,
        "sources": sources,
        "centralScope": local_auth_central.central_merged_candidate_scope(extension),
    }
    bindings = {
        "operation": "candidate", "repository": BUILD, "repositoryId": repo["id"],
        "targetMainSha": target_sha, "policySha": central, "centralMainSha": central,
        "verifierSha": central, "manifestBlob": manifest_file["sha"],
        "upstreamSourcesSha256": hashlib.sha256(verifier.canonical_json(sources)).hexdigest(),
        "issuerKeyId": policy["issuerKeyId"], "policyEpoch": policy["policyEpoch"],
    }
    anchor_record = {
        "mode": local_auth_central.MERGED_CANDIDATE_ISSUANCE_MODE,
        "repository": BUILD,
        "extension": extension,
        "targetMainSha": target_sha,
        "ownerCommentId": owner_comment_id,
        "commentCreatedAt": anchor["createdAt"],
        "command": anchor["command"],
        "candidatePrNumber": candidate_pr_number,
        "candidateId": merged_candidate["candidateId"],
        "originRunId": merged_candidate["originRunId"],
        "originRunAttempt": merged_candidate["originRunAttempt"],
        "originArtifactId": merged_candidate["originArtifactId"],
        "originArtifactDigest": merged_candidate["originArtifactDigest"],
        "originBaseSha": merged_candidate["originBaseSha"],
        "originHeadSha": merged_candidate["originHeadSha"],
        "prHeadSha": merged_candidate["prHeadSha"],
        "originManifestBlob": merged_candidate["originManifestBlob"],
        "manifestBlob": merged_candidate["manifestBlob"],
        "mergeCommitSha": merged_candidate["mergeCommitSha"],
        "policyEpoch": policy["policyEpoch"],
    }
    return policy, frozenset(entries), bindings, verifier.canonical_json(inputs), anchor_record


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--mode",
        choices=(
            "fleet-candidate",
            local_auth_central.INITIAL_ISSUANCE_MODE,
            local_auth_central.MERGED_CANDIDATE_ISSUANCE_MODE,
            local_auth_central.REPACKAGING_ISSUANCE_MODE,
        ),
        default="fleet-candidate",
    )
    parser.add_argument("--repository", required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--consumer-run", type=int)
    parser.add_argument("--owner-comment-id", type=int)
    parser.add_argument("--candidate-pr-number", type=int)
    parser.add_argument("--prior-tag")
    parser.add_argument("--new-tag")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--extension")
    args = parser.parse_args()
    try:
        if args.mode != local_auth_central.REPACKAGING_ISSUANCE_MODE:
            need(args.prior_tag is None and args.new_tag is None, "INVALID_ISSUANCE_MODE_INPUTS")
        if args.mode in (local_auth_central.INITIAL_ISSUANCE_MODE,
                         local_auth_central.REPACKAGING_ISSUANCE_MODE):
            need(args.consumer_run is None and args.candidate_pr_number is None,
                 "INVALID_ISSUANCE_MODE_INPUTS")
            if args.mode == local_auth_central.REPACKAGING_ISSUANCE_MODE:
                need(args.owner_comment_id is not None, "INVALID_REPACKAGING_ANCHOR")
                policy, _, bindings, inputs, anchor_record = prepare_repackaging(
                    args.repository, args.target, args.owner_comment_id, args.prior_tag,
                    args.new_tag, extension=args.extension)
                anchor_path = "repackaging-anchor.json"
            else:
                need(args.owner_comment_id is not None, "INVALID_INITIAL_ANCHOR")
                policy, _, bindings, inputs, anchor_record = prepare_initial(
                    args.repository, args.target, args.owner_comment_id, extension=args.extension)
                anchor_path = "initial-anchor.json"
            args.output.mkdir(exist_ok=True)
            (args.output / "inputs.json").write_bytes(inputs)
            (args.output / "bindings.json").write_bytes(verifier.canonical_json(bindings))
            (args.output / "issuer-public-key.txt").write_text(policy["issuerPublicKey"] + "\n")
            (args.output / anchor_path).write_bytes(verifier.canonical_json(anchor_record))
        elif args.mode == local_auth_central.MERGED_CANDIDATE_ISSUANCE_MODE:
            need(args.consumer_run is None, "INVALID_ISSUANCE_MODE_INPUTS")
            need(args.owner_comment_id is not None, "INVALID_MERGED_CANDIDATE_ANCHOR")
            need(args.candidate_pr_number is not None, "INVALID_MERGED_CANDIDATE_PR")
            policy, _, bindings, inputs, anchor_record = prepare_merged_candidate(
                args.repository, args.target, args.owner_comment_id, args.candidate_pr_number,
                extension=args.extension)
            args.output.mkdir(exist_ok=True)
            (args.output / "inputs.json").write_bytes(inputs)
            (args.output / "bindings.json").write_bytes(verifier.canonical_json(bindings))
            (args.output / "issuer-public-key.txt").write_text(policy["issuerPublicKey"] + "\n")
            (args.output / "merged-candidate-anchor.json").write_bytes(
                verifier.canonical_json(anchor_record))
        else:
            need(args.owner_comment_id is None and args.candidate_pr_number is None,
                 "INVALID_ISSUANCE_MODE_INPUTS")
            need(args.consumer_run is not None, "INVALID_CONSUMER_RUN")
            policy, _, bindings, inputs = prepare(args.repository, args.target, args.consumer_run,
                                                  extension=args.extension)
            args.output.mkdir(exist_ok=True)
            (args.output / "inputs.json").write_bytes(inputs)
            (args.output / "bindings.json").write_bytes(verifier.canonical_json(bindings))
            (args.output / "issuer-public-key.txt").write_text(policy["issuerPublicKey"] + "\n")
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError, candidate.WatchError, upstream_source.UpstreamSourceError) as exc:
        print("Local authorization candidate refused: " + str(exc), file=sys.stderr)
        sys.exit(1)
