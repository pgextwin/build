from __future__ import annotations

import hashlib
import html
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable

import upstream_source

PRE_RELEASE_WORDS = re.compile(r"(?:^|[._-])(alpha|beta|rc|preview|pre)(?:[0-9._-]|$)", re.I)
VERSION_BITS = re.compile(r"\d+")
WATCH_SECTION_FIELDS = {"strategy", "prereleases", "stableTagPattern", "perPostgresql"}


class WatchError(RuntimeError):
    pass


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def safe_text(value: Any, limit: int = 300) -> str:
    text = str(value if value is not None else "")
    text = " ".join(text.replace("\r", " ").replace("\n", " ").split())
    text = text.replace("${{", "$&#123;&#123;")
    return html.escape(text[:limit], quote=False)


def natural_key(value: str) -> tuple[int, ...]:
    bits = tuple(int(x) for x in VERSION_BITS.findall(value))
    return bits or (0,)


def github_get_json(url: str, token: str | None = None, timeout: int = 30) -> Any:
    try:
        return upstream_source.fetch_json(url, token=token, timeout=timeout)
    except upstream_source.UpstreamSourceError as exc:
        raise WatchError(str(exc)) from exc.__cause__ or exc


def resolve_watch(extension: dict[str, Any], legacy_watch: dict[str, Any] | None = None) -> dict[str, Any]:
    if legacy_watch is not None:
        return legacy_watch
    if "watch" not in extension:
        raise WatchError("no legacy update-watch file or extension watch section")
    section = extension["watch"]
    if not isinstance(section, dict) or set(section) - WATCH_SECTION_FIELDS - {"repository"}:
        raise WatchError("invalid extension watch section fields")
    upstream = extension.get("upstream")
    repository = upstream.get("repository") if isinstance(upstream, dict) else None
    if not isinstance(repository, str) or not repository:
        raise WatchError("extension watch requires upstream.repository")
    if "repository" in section and section["repository"] != repository:
        raise WatchError("extension watch repository must match upstream.repository")
    return {"schemaVersion": 1, **section, "repository": repository}


def load_watch(extension: dict[str, Any], path: str | Path) -> dict[str, Any]:
    try:
        legacy_watch = json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return resolve_watch(extension)
    if not isinstance(legacy_watch, dict):
        raise WatchError("JSON root must be an object")
    return resolve_watch(extension, legacy_watch)


def validate_watch_semantics(extension: dict[str, Any], watch: dict[str, Any]) -> None:
    upstream = extension.get("upstream", {})
    if upstream.get("repository") != watch.get("repository"):
        raise WatchError("update-watch repository must match config/extension.json upstream.repository")
    try:
        upstream_source.upstream_host(upstream)
    except upstream_source.UpstreamSourceError as exc:
        raise WatchError(str(exc)) from exc
    if "source" in watch or watch.get("prereleases") is not False:
        raise WatchError("only stable-only update watches without watch.source are supported in schemaVersion 1")
    strategy = watch.get("strategy")
    if strategy == "releases-per-postgresql":
        current = upstream.get("perPostgresql")
        if not isinstance(current, dict) or not current:
            raise WatchError("per-PostgreSQL watch requires upstream.perPostgresql in extension config")
        rules = watch.get("perPostgresql")
        if not isinstance(rules, dict) or not rules:
            raise WatchError("per-PostgreSQL watch requires perPostgresql rules")
        for major in current:
            if str(major) not in rules:
                raise WatchError(f"missing update-watch rule for PostgreSQL {major}")
    elif strategy in {"releases", "tags"}:
        if not upstream.get("ref") or not upstream.get("version"):
            raise WatchError("single-version watch requires upstream.ref and upstream.version")
        if not watch.get("stableTagPattern"):
            raise WatchError("single-version watch requires stableTagPattern")
    else:
        raise WatchError(f"unsupported strategy: {strategy}")


def _candidate_from_release(
    host: str, repository: str, release: dict[str, Any], pattern: re.Pattern[str]
) -> dict[str, Any] | None:
    parsed = upstream_source.parse_release_item(host, repository, release)
    if parsed is None:
        return None
    tag = parsed["tag"]
    if PRE_RELEASE_WORDS.search(tag) or not pattern.fullmatch(tag):
        return None
    return {
        "ref": tag,
        "version": _version_from_match(pattern.fullmatch(tag), tag),
        "url": parsed["url"],
        "publishedAt": parsed["publishedAt"],
        "source": "release",
    }


def _candidate_from_tag(
    host: str, repository: str, item: dict[str, Any], pattern: re.Pattern[str]
) -> dict[str, Any] | None:
    parsed = upstream_source.parse_tag_item(host, repository, item)
    if parsed is None:
        return None
    tag = parsed["tag"]
    if PRE_RELEASE_WORDS.search(tag) or not pattern.fullmatch(tag):
        return None
    return {
        "ref": tag,
        "version": _version_from_match(pattern.fullmatch(tag), tag),
        "url": parsed["url"],
        "publishedAt": None,
        "source": "tag",
    }


def _version_from_match(match: re.Match[str] | None, fallback: str) -> str:
    if match is not None and "version" in match.groupdict() and match.group("version"):
        return match.group("version").replace("_", ".")
    return fallback


def _best(candidates: Iterable[dict[str, Any]]) -> dict[str, Any] | None:
    items = list(candidates)
    if not items:
        return None
    return max(items, key=lambda x: natural_key(str(x["version"])))


def detect_extension_update(
    extension: dict[str, Any],
    watch: dict[str, Any],
    fetch_json: Callable[[str], Any],
    detected_at: str,
    watcher_repository: str,
    watcher_sha: str,
) -> dict[str, Any]:
    validate_watch_semantics(extension, watch)
    host = upstream_source.upstream_host(extension.get("upstream"))
    repository = watch["repository"]
    strategy = watch["strategy"]
    payload = fetch_json(upstream_source.list_url(host, repository, strategy))
    if not isinstance(payload, list):
        raise WatchError("upstream response must be a JSON array")

    result: dict[str, Any] = {
        "schemaVersion": 1,
        "kind": "extension-upstream",
        "extension": extension.get("name"),
        "repository": repository,
        "strategy": strategy,
        "status": "up-to-date",
        "current": None,
        "candidate": None,
        "updates": [],
        "informationalCandidates": [],
        "detectedAt": detected_at,
        "watcher": {"repository": watcher_repository, "sha": watcher_sha},
    }

    if strategy == "releases-per-postgresql":
        currents = extension["upstream"]["perPostgresql"]
        result["current"] = {str(k): v for k, v in currents.items()}
        for major, rule in watch["perPostgresql"].items():
            pattern = re.compile(rule["tagPattern"])
            candidates = [
                _candidate_from_release(host, repository, x, pattern)
                for x in payload if isinstance(x, dict)
            ]
            best = _best(x for x in candidates if x)
            if major not in currents:
                if best and rule.get("informational", False):
                    info = dict(best)
                    info["postgresqlMajor"] = int(major)
                    result["informationalCandidates"].append(info)
                continue
            current = currents[major]
            if best and best["ref"] != current["ref"] and natural_key(best["version"]) > natural_key(str(current["version"])):
                update = {
                    "postgresqlMajor": int(major),
                    "current": {"ref": current["ref"], "version": current["version"]},
                    "candidate": best,
                }
                result["updates"].append(update)
        if result["updates"]:
            result["status"] = "update-available"
            result["candidate"] = {"perPostgresql": result["updates"]}
        return result

    pattern = re.compile(watch["stableTagPattern"])
    if strategy == "releases":
        candidates = [
            _candidate_from_release(host, repository, x, pattern)
            for x in payload if isinstance(x, dict)
        ]
    else:
        candidates = [
            _candidate_from_tag(host, repository, x, pattern)
            for x in payload if isinstance(x, dict)
        ]
    best = _best(x for x in candidates if x)
    current = extension["upstream"]
    result["current"] = {"ref": current["ref"], "version": current["version"]}
    if best and best["ref"] != current["ref"] and natural_key(best["version"]) > natural_key(str(current["version"])):
        result["status"] = "update-available"
        result["candidate"] = best
        majors = extension.get("postgresql", {}).get("majors")
        if majors is None:
            majors = list(range(int(extension["postgresql"]["minMajor"]), int(extension["postgresql"]["maxMajor"]) + 1))
        result["updates"] = [{"postgresqlMajors": majors, "current": result["current"], "candidate": best}]
    return result


def candidate_signature(result: dict[str, Any]) -> str:
    stable = {
        "kind": result.get("kind"),
        "extension": result.get("extension"),
        "repository": result.get("repository"),
        "status": result.get("status"),
        "updates": result.get("updates", []),
        "drift": result.get("drift", []),
        "newMajors": result.get("newMajors", []),
    }
    encoded = json.dumps(stable, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def decide_issue_action(result: dict[str, Any], issues: list[dict[str, Any]], marker: str) -> dict[str, Any]:
    owned = [i for i in issues if marker in str(i.get("body") or "") and str(i.get("state", "OPEN")).upper() == "OPEN"]
    if len(owned) > 1:
        raise WatchError("multiple open automation-owned issues found for one watch marker")
    existing = owned[0] if owned else None
    if result.get("status") == "indeterminate":
        raise WatchError("indeterminate detection result must not mutate issues")
    if result.get("status") == "up-to-date":
        return {"action": "close", "issue": existing} if existing else {"action": "none", "issue": None}
    if result.get("status") != "update-available":
        raise WatchError(f"unsupported detection status: {result.get('status')}")
    sig_marker = f"<!-- pgextwin-update-watch-candidate:{candidate_signature(result)} -->"
    if existing is None:
        return {"action": "create", "issue": None, "signatureMarker": sig_marker}
    if sig_marker in str(existing.get("body") or ""):
        return {"action": "none", "issue": existing, "signatureMarker": sig_marker}
    return {"action": "update", "issue": existing, "signatureMarker": sig_marker}
