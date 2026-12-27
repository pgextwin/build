#!/usr/bin/env python3
"""Unified multi-host upstream source abstraction (GitHub and GitLab).

Single source of truth for:
- supported upstream hosts (upstream.host SSOT, defaulting to "github.com")
- host-agnostic watch strategies ("releases", "tags", "releases-per-postgresql")
- host-scoped HTTP JSON requests (GITHUB_TOKEN is sent ONLY to api.github.com)
- upstream release/tag listing, tag peeling, file/tree reads, archive SHA-256,
  and pinned git checkout.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
from typing import Any, Callable
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlparse
from urllib.request import Request, urlopen

DEFAULT_HOST = "github.com"
SUPPORTED_HOSTS = ("github.com", "gitlab.com")
STRATEGIES = ("releases", "tags", "releases-per-postgresql")
GITHUB_API_HOST = "api.github.com"

REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
TAG_RE = re.compile(r"^[A-Za-z0-9._/-]{1,128}$")


class UpstreamSourceError(RuntimeError):
    """Fail-closed error for upstream host, transport, or payload violations."""


def normalize_host(host: str | None = None) -> str:
    if host is None:
        return DEFAULT_HOST
    if not isinstance(host, str) or host not in SUPPORTED_HOSTS:
        raise UpstreamSourceError(f"unsupported upstream host: {host!r}")
    return host


def upstream_host(upstream: dict[str, Any] | None) -> str:
    if not isinstance(upstream, dict):
        return DEFAULT_HOST
    return normalize_host(upstream.get("host"))


def validate_repository(repository: str) -> str:
    if (
        not isinstance(repository, str)
        or not REPO_RE.fullmatch(repository)
        or any(part in {".", ".."} for part in repository.split("/"))
    ):
        raise UpstreamSourceError(f"invalid upstream repository: {repository!r}")
    return repository


def validate_commit(commit: str) -> str:
    if not isinstance(commit, str) or not SHA40_RE.fullmatch(commit):
        raise UpstreamSourceError(f"invalid upstream commit SHA: {commit!r}")
    return commit.lower()


def validate_tag(tag: str) -> str:
    if (
        not isinstance(tag, str)
        or not TAG_RE.fullmatch(tag)
        or tag.startswith("-")
        or ".." in tag
    ):
        raise UpstreamSourceError(f"invalid upstream tag: {tag!r}")
    return tag


def validate_strategy(strategy: str) -> str:
    if not isinstance(strategy, str) or strategy not in STRATEGIES:
        raise UpstreamSourceError(f"unsupported watch strategy: {strategy!r}")
    return strategy


def is_github_api_url(url: str) -> bool:
    parsed = urlparse(url)
    return parsed.scheme == "https" and (parsed.hostname or "").lower() == GITHUB_API_HOST


def build_request_headers(url: str, token: str | None = None) -> dict[str, str]:
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise UpstreamSourceError(f"upstream URL must use https: {url!r}")
    headers = {
        "Accept": "application/json",
        "User-Agent": "pgextwin-update-watch/1",
    }
    if is_github_api_url(url):
        headers["Accept"] = "application/vnd.github+json"
        headers["X-GitHub-Api-Version"] = "2022-11-28"
        if token:
            headers["Authorization"] = f"Bearer {token}"
    return headers


def fetch_json(url: str, token: str | None = None, timeout: int = 30) -> Any:
    headers = build_request_headers(url, token)
    try:
        with urlopen(Request(url, headers=headers), timeout=timeout) as response:
            raw = response.read().decode("utf-8")
    except (HTTPError, URLError, TimeoutError, OSError) as exc:
        raise UpstreamSourceError(f"upstream query failed: {exc}") from exc
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise UpstreamSourceError(f"upstream returned malformed JSON: {exc}") from exc


def repo_web_url(host: str | None, repository: str) -> str:
    h = normalize_host(host)
    r = validate_repository(repository)
    return f"https://{h}/{r}"


def clone_url(host: str | None, repository: str) -> str:
    return f"{repo_web_url(host, repository)}.git"


def tag_web_url(host: str | None, repository: str, tag: str) -> str:
    h = normalize_host(host)
    r = validate_repository(repository)
    encoded_tag = quote(tag, safe="")
    if h == "gitlab.com":
        return f"https://gitlab.com/{r}/-/tree/{encoded_tag}"
    return f"https://github.com/{r}/tree/{encoded_tag}"


def archive_url(host: str | None, repository: str, commit: str) -> str:
    h = normalize_host(host)
    r = validate_repository(repository)
    sha = validate_commit(commit)
    if h == "gitlab.com":
        repo_name = r.split("/")[-1]
        return f"https://gitlab.com/{r}/-/archive/{sha}/{repo_name}-{sha}.tar.gz"
    return f"https://codeload.github.com/{r}/tar.gz/{sha}"


def archive_sha256(host: str | None, repository: str, commit: str, timeout: int = 60) -> str:
    url = archive_url(host, repository, commit)
    req = Request(url, headers={"User-Agent": "pgextwin-upstream-source/1"})
    with urlopen(req, timeout=timeout) as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def list_url(host: str | None, repository: str, strategy: str) -> str:
    h = normalize_host(host)
    r = validate_repository(repository)
    s = validate_strategy(strategy)
    if h == "gitlab.com":
        project_id = quote(r, safe="")
        if s == "tags":
            return f"https://gitlab.com/api/v4/projects/{project_id}/repository/tags?per_page=100"
        return f"https://gitlab.com/api/v4/projects/{project_id}/releases?per_page=100"
    endpoint = "tags?per_page=100" if s == "tags" else "releases?per_page=100"
    return f"https://api.github.com/repos/{r}/{endpoint}"


def parse_release_item(host: str | None, repository: str, item: dict[str, Any]) -> dict[str, Any] | None:
    h = normalize_host(host)
    if h == "gitlab.com":
        if item.get("upcoming_release"):
            return None
        tag = item.get("tag_name")
        if not isinstance(tag, str) or not tag:
            return None
        links = item.get("_links") if isinstance(item.get("_links"), dict) else {}
        url = str(links.get("self") or f"https://gitlab.com/{repository}/-/releases/{quote(tag, safe='')}")
        return {
            "tag": tag,
            "url": url,
            "publishedAt": item.get("released_at") or item.get("created_at"),
        }
    if item.get("draft") or item.get("prerelease"):
        return None
    tag = item.get("tag_name")
    if not isinstance(tag, str) or not tag:
        return None
    return {
        "tag": tag,
        "url": str(item.get("html_url") or ""),
        "publishedAt": item.get("published_at"),
    }


def parse_tag_item(host: str | None, repository: str, item: dict[str, Any]) -> dict[str, Any] | None:
    h = normalize_host(host)
    tag = item.get("name")
    if not isinstance(tag, str) or not tag:
        return None
    return {
        "tag": tag,
        "url": tag_web_url(h, repository, tag),
        "publishedAt": None,
    }


def peel_tag(
    host: str | None,
    repository: str,
    tag: str,
    fetch: Callable[[str], Any],
) -> str:
    h = normalize_host(host)
    r = validate_repository(repository)
    t = validate_tag(tag)
    if h == "gitlab.com":
        project_id = quote(r, safe="")
        url = f"https://gitlab.com/api/v4/projects/{project_id}/repository/tags/{quote(t, safe='')}"
        tag_obj = fetch(url)
        if not isinstance(tag_obj, dict):
            raise UpstreamSourceError("GitLab tag response must be an object")
        commit_obj = tag_obj.get("commit")
        sha = commit_obj.get("id") if isinstance(commit_obj, dict) else None
        if not isinstance(sha, str) or not SHA40_RE.fullmatch(sha):
            raise UpstreamSourceError("invalid GitLab tag commit SHA")
        return sha.lower()

    prefix = f"https://api.github.com/repos/{r}"
    ref_object = fetch(f"{prefix}/git/ref/tags/{quote(t, safe='/')}")
    if not isinstance(ref_object, dict):
        raise UpstreamSourceError("Git tag reference must be an object")
    target = ref_object.get("object")
    for i in range(5):
        if not isinstance(target, dict) or target.get("type") not in {"commit", "tag"}:
            raise UpstreamSourceError("unsupported or missing Git tag object")
        sha = target.get("sha")
        if not isinstance(sha, str) or not SHA40_RE.fullmatch(sha):
            raise UpstreamSourceError("invalid object SHA")
        if target["type"] == "commit":
            return sha.lower()
        tag_object = fetch(f"{prefix}/git/tags/{sha}")
        if not isinstance(tag_object, dict):
            raise UpstreamSourceError("annotated tag response must be an object")
        if i == 0 and tag_object.get("tag") != t:
            raise UpstreamSourceError("annotated tag name does not match")
        target = tag_object.get("object")
    raise UpstreamSourceError("annotated tag nesting too deep")


def fetch_file_bytes(
    host: str | None,
    repository: str,
    path: str,
    commit: str,
    fetch: Callable[[str], Any],
) -> bytes:
    h = normalize_host(host)
    r = validate_repository(repository)
    sha = validate_commit(commit)
    if h == "gitlab.com":
        project_id = quote(r, safe="")
        encoded_path = quote(path, safe="")
        url = f"https://gitlab.com/api/v4/projects/{project_id}/repository/files/{encoded_path}?ref={sha}"
        obj = fetch(url)
        if not isinstance(obj, dict) or obj.get("encoding") != "base64" or not isinstance(obj.get("content"), str):
            raise UpstreamSourceError(f"invalid GitLab file payload for {path!r}")
        return base64.b64decode(obj["content"], validate=False)

    url = f"https://api.github.com/repos/{r}/contents/{quote(path, safe='/')}?ref={sha}"
    obj = fetch(url)
    return _decode_github_contents_file(obj, path)


def _decode_github_contents_file(source: Any, expected_path: str) -> bytes:
    """Decode a GitHub Contents payload, verifying the Git blob digest."""
    if (
        not isinstance(source, dict)
        or source.get("path") != expected_path
        or source.get("encoding") != "base64"
        or not isinstance(source.get("sha"), str)
        or not SHA40_RE.fullmatch(source["sha"])
        or not isinstance(source.get("content"), str)
        or not 0 < len(source["content"]) <= 2 * 1024 * 1024
    ):
        raise UpstreamSourceError("invalid GitHub Contents file identity")
    compact = source["content"].replace("\r", "").replace("\n", "")
    try:
        raw = base64.b64decode(compact, validate=True)
    except ValueError as exc:
        raise UpstreamSourceError("invalid GitHub Contents base64 bytes") from exc
    if (
        not 0 < len(raw) <= 1024 * 1024
        or base64.b64encode(raw).decode("ascii") != compact
    ):
        raise UpstreamSourceError("invalid GitHub Contents base64 bytes")
    if "size" in source and (
        not isinstance(source["size"], int) or source["size"] != len(raw)
    ):
        raise UpstreamSourceError("GitHub Contents file size mismatch")
    blob = hashlib.sha1(
        b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw
    ).hexdigest()
    if blob != source["sha"]:
        raise UpstreamSourceError("GitHub Contents Git blob digest mismatch")
    return raw


def fetch_file_text(
    host: str | None,
    repository: str,
    path: str,
    commit: str,
    fetch: Callable[[str], Any],
) -> str:
    return fetch_file_bytes(host, repository, path, commit, fetch).decode("utf-8")


def fetch_tree(
    host: str | None,
    repository: str,
    commit: str,
    fetch: Callable[[str], Any],
) -> list[dict[str, Any]]:
    h = normalize_host(host)
    r = validate_repository(repository)
    sha = validate_commit(commit)
    if h == "gitlab.com":
        project_id = quote(r, safe="")
        entries: list[dict[str, Any]] = []
        for page in range(1, 21):
            url = (
                f"https://gitlab.com/api/v4/projects/{project_id}/repository/tree"
                f"?ref={sha}&recursive=true&per_page=100&page={page}"
            )
            batch = fetch(url)
            if not isinstance(batch, list):
                raise UpstreamSourceError("GitLab repository tree must be a JSON array")
            for item in batch:
                if isinstance(item, dict) and isinstance(item.get("path"), str):
                    entries.append({
                        "path": item["path"],
                        "type": item.get("type"),
                        "sha": item.get("id"),
                    })
            if len(batch) < 100:
                return entries
        raise UpstreamSourceError("GitLab repository tree exceeded page limit")

    obj = fetch(f"https://api.github.com/repos/{r}/git/trees/{sha}")
    if (
        not isinstance(obj, dict)
        or obj.get("truncated") is not False
        or not isinstance(obj.get("tree"), list)
    ):
        raise UpstreamSourceError("upstream Git tree is missing, malformed or truncated")
    return obj["tree"]


def checkout(
    host: str | None,
    repository: str,
    ref: str,
    dest: str | Path,
    *,
    expected_commit: str | None = None,
) -> str:
    url = clone_url(host, repository)
    if expected_commit is not None:
        expected_commit = validate_commit(expected_commit)
    target_ref = expected_commit if expected_commit else validate_tag(ref)
    dest_path = Path(dest)
    dest_path.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", str(dest_path)], check=True)
    subprocess.run(
        ["git", "-C", str(dest_path), "fetch", "--depth", "1", "--no-tags", url, target_ref],
        check=True,
    )
    subprocess.run(
        ["git", "-C", str(dest_path), "checkout", "--detach", "-q", "FETCH_HEAD"],
        check=True,
    )
    actual = subprocess.check_output(
        ["git", "-C", str(dest_path), "rev-parse", "HEAD"], encoding="utf-8"
    ).strip().lower()
    if expected_commit is not None and actual != expected_commit:
        raise UpstreamSourceError(
            f"Upstream SHA mismatch: expected {expected_commit}, got {actual}"
        )
    return actual


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    co = sub.add_parser("checkout", help="Shallow-checkout a pinned upstream commit or ref")
    co.add_argument("--host", default=DEFAULT_HOST)
    co.add_argument("--repository", required=True)
    co.add_argument("--ref", default="")
    co.add_argument("--commit", default="")
    co.add_argument("--dest", required=True)

    args = parser.parse_args(argv)
    try:
        if args.command == "checkout":
            expected = args.commit.strip() or None
            actual = checkout(
                args.host,
                args.repository,
                args.ref or (expected or ""),
                args.dest,
                expected_commit=expected,
            )
            print(f"Checked out {args.host}/{args.repository} at {actual}")
    except (UpstreamSourceError, subprocess.SubprocessError, OSError) as exc:
        print(f"upstream_source error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
