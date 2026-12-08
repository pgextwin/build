#!/usr/bin/env python3
"""Update the Latest release cell in root README.md and README_ja.md.

Given a central release tag of the form ``<ext>/<version>`` where ``<ext>`` is
registered in ``metadata/automation-fleet.json`` and ``<version>`` matches the
pgextwin Windows release tag contract (``v<ver>[-YYYYMMDD]-windows.<N>``), this
script updates ONLY the "Latest release / 最新リリース" cell for ``<ext>`` in
both ``README.md`` and ``README_ja.md``.

Out-of-scope tags (unknown extension, non-``windows.<N>`` tag, etc.) exit 0
without modifying any files. Already up-to-date READMEs are a no-op (idempotent).
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_FLEET = ROOT / "metadata" / "automation-fleet.json"
DEFAULT_README_EN = ROOT / "README.md"
DEFAULT_README_JA = ROOT / "README_ja.md"

RELEASE_URL_PREFIX = "https://github.com/pgextwin/build/releases/tag/"
UNPUBLISHED_CELL = "—"
# Matches scripts/fleet-release-identity.py TAG_NAME with \Z so trailing newlines never match.
VERSION_RE = re.compile(r"^v[0-9]+(?:\.[0-9]+){1,3}(?:-[0-9]{8})?-windows\.[1-9][0-9]*\Z")


class ReadmeUpdateError(ValueError):
    """Raised when fleet metadata or README table structure cannot be updated safely."""


def load_known_extensions(fleet_path: Path = DEFAULT_FLEET) -> frozenset[str]:
    """Load the registered extension names from metadata/automation-fleet.json."""
    try:
        data = json.loads(Path(fleet_path).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise ReadmeUpdateError(f"cannot read fleet registry {fleet_path}: {exc}") from exc

    if not isinstance(data, dict):
        raise ReadmeUpdateError(f"{fleet_path}: expected JSON object")
    entries = data.get("entries")
    if not isinstance(entries, list) or not entries:
        raise ReadmeUpdateError(f"{fleet_path}: missing non-empty 'entries' list")

    extensions: set[str] = set()
    for entry in entries:
        repo = entry.get("repository") if isinstance(entry, dict) else None
        if not isinstance(repo, str) or not repo.startswith("pgextwin/"):
            raise ReadmeUpdateError(f"{fleet_path}: malformed fleet entry {entry!r}")
        name = repo.split("/", 1)[1]
        if not name or "/" in name:
            raise ReadmeUpdateError(f"{fleet_path}: invalid extension name in {repo!r}")
        extensions.add(name)
    return frozenset(extensions)


def parse_release_tag(tag: str, known_extensions: frozenset[str]) -> tuple[str, str] | None:
    """Parse an in-scope central release tag into ``(extension, version)``.

    Returns ``None`` for any tag outside the known extension set or Windows
    release tag format.
    """
    if not isinstance(tag, str) or not tag:
        return None
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in tag):
        return None
    parts = tag.split("/")
    if len(parts) != 2:
        return None
    ext, version = parts
    if ext not in known_extensions:
        return None
    if not VERSION_RE.fullmatch(version):
        return None
    return ext, version


def format_release_cell(ext: str, version: str) -> str:
    """Format the canonical Markdown link cell for an extension release."""
    return f"[`{version}`]({RELEASE_URL_PREFIX}{ext}/{version})"


def _row_pattern(ext: str) -> re.Pattern[str]:
    return re.compile(
        rf"^(\|\s*`{re.escape(ext)}`\s*\|\s*[^|\r\n]+\|\s*)"
        rf"([^|\r\n]+?)"
        rf"(\s*\|[^\r\n]*)(\r?\n?)\Z"
    )


def _cell_pattern(ext: str) -> re.Pattern[str]:
    return re.compile(
        rf"^\[`([^`\r\n]+)`\]\({re.escape(RELEASE_URL_PREFIX)}"
        rf"{re.escape(ext)}/([^)\s\r\n]+)\)\Z"
    )


def extract_release_cell(
    text: str,
    ext: str,
    *,
    path_label: str = "README",
    allow_unpublished: bool = False,
) -> tuple[str, str, str]:
    """Return ``(cell_text, display_version, url_version)`` for ``ext`` in ``text``."""
    row_re = _row_pattern(ext)
    cell_re = _cell_pattern(ext)
    matches = []
    for line in text.splitlines(keepends=True):
        m = row_re.match(line)
        if m:
            matches.append(m)
    if len(matches) == 0:
        raise ReadmeUpdateError(f"{path_label}: row for extension {ext!r} not found")
    if len(matches) > 1:
        raise ReadmeUpdateError(f"{path_label}: duplicate rows for extension {ext!r}")
    cell = matches[0].group(2)
    if allow_unpublished and cell == UNPUBLISHED_CELL:
        return cell, "", ""
    cell_match = cell_re.fullmatch(cell)
    if not cell_match:
        raise ReadmeUpdateError(
            f"{path_label}: unexpected Latest release cell format for {ext!r}: {cell!r}"
        )
    return cell, cell_match.group(1), cell_match.group(2)


def update_readme_text(
    text: str,
    ext: str,
    version: str,
    *,
    path_label: str = "README",
) -> tuple[str, bool, str]:
    """Return ``(updated_text, changed, previous_cell)`` for a single README."""
    row_re = _row_pattern(ext)
    cell_re = _cell_pattern(ext)
    lines = text.splitlines(keepends=True)

    match_indices: list[tuple[int, re.Match[str]]] = []
    for idx, line in enumerate(lines):
        m = row_re.match(line)
        if m:
            match_indices.append((idx, m))

    if len(match_indices) == 0:
        raise ReadmeUpdateError(f"{path_label}: row for extension {ext!r} not found")
    if len(match_indices) > 1:
        raise ReadmeUpdateError(f"{path_label}: duplicate rows for extension {ext!r}")

    target_idx, match = match_indices[0]
    prefix, old_cell, suffix, newline = match.groups()
    if old_cell != UNPUBLISHED_CELL and not cell_re.fullmatch(old_cell):
        raise ReadmeUpdateError(
            f"{path_label}: unexpected Latest release cell format for {ext!r}: {old_cell!r}"
        )

    new_cell = format_release_cell(ext, version)
    if old_cell == new_cell:
        return text, False, old_cell

    updated_lines = list(lines)
    updated_lines[target_idx] = f"{prefix}{new_cell}{suffix}{newline}"
    updated_text = "".join(updated_lines)

    # Self-check invariants before returning: only the target row changed and
    # its display version and URL tag both equal ``version``.
    if len(updated_lines) != len(lines):
        raise ReadmeUpdateError(f"{path_label}: internal error: line count changed")
    for idx, (before, after) in enumerate(zip(lines, updated_lines)):
        if idx != target_idx and before != after:
            raise ReadmeUpdateError(f"{path_label}: internal error: unrelated line {idx + 1} changed")
    checked_cell, display_ver, url_ver = extract_release_cell(
        updated_text, ext, path_label=path_label
    )
    if checked_cell != new_cell or display_ver != version or url_ver != version:
        raise ReadmeUpdateError(f"{path_label}: internal error: post-update verification failed")

    return updated_text, True, old_cell


def update_readme_files(
    tag: str,
    *,
    readme_en: Path = DEFAULT_README_EN,
    readme_ja: Path = DEFAULT_README_JA,
    fleet_path: Path = DEFAULT_FLEET,
    check_only: bool = False,
) -> dict:
    """Update README.md and README_ja.md atomically for a central release tag."""
    known_extensions = load_known_extensions(fleet_path)
    parsed = parse_release_tag(tag, known_extensions)
    if parsed is None:
        return {
            "status": "skipped",
            "reason": "out_of_scope_tag",
            "tag": tag,
            "extension": "",
            "version": "",
            "cell": "",
            "changed": False,
            "changed_files": [],
        }

    ext, version = parsed
    en_path = Path(readme_en)
    ja_path = Path(readme_ja)

    # Preserve exact raw newlines when reading and writing.
    try:
        with en_path.open("r", encoding="utf-8", newline="") as fh:
            en_text = fh.read()
        with ja_path.open("r", encoding="utf-8", newline="") as fh:
            ja_text = fh.read()
    except (OSError, UnicodeDecodeError) as exc:
        raise ReadmeUpdateError(f"cannot read README files: {exc}") from exc

    # Compute and validate BOTH files in memory before writing either file.
    new_en_text, en_changed, old_en_cell = update_readme_text(
        en_text, ext, version, path_label=en_path.name
    )
    new_ja_text, ja_changed, old_ja_cell = update_readme_text(
        ja_text, ext, version, path_label=ja_path.name
    )

    en_cell, en_disp, en_url = extract_release_cell(new_en_text, ext, path_label=en_path.name)
    ja_cell, ja_disp, ja_url = extract_release_cell(new_ja_text, ext, path_label=ja_path.name)
    expected_cell = format_release_cell(ext, version)
    if (
        en_cell != expected_cell
        or ja_cell != expected_cell
        or en_cell != ja_cell
        or en_disp != version
        or en_url != version
        or ja_disp != version
        or ja_url != version
    ):
        raise ReadmeUpdateError("cross-file README verification failed")

    changed_files: list[str] = []
    if en_changed:
        changed_files.append(en_path.name)
        if not check_only:
            with en_path.open("w", encoding="utf-8", newline="") as fh:
                fh.write(new_en_text)
    if ja_changed:
        changed_files.append(ja_path.name)
        if not check_only:
            with ja_path.open("w", encoding="utf-8", newline="") as fh:
                fh.write(new_ja_text)

    changed = bool(changed_files)
    return {
        "status": "updated" if changed else "unchanged",
        "tag": tag,
        "extension": ext,
        "version": version,
        "cell": expected_cell,
        "changed": changed,
        "changed_files": changed_files,
        "previous": {
            "en": old_en_cell,
            "ja": old_ja_cell,
        },
    }


def _write_github_output(path: Path, result: dict) -> None:
    fields = {
        "status": result["status"],
        "changed": "true" if result["changed"] else "false",
        "extension": result["extension"],
        "version": result["version"],
        "tag": result["tag"] if result["extension"] else "",
    }
    for key, value in fields.items():
        if "\n" in value or "\r" in value:
            raise ReadmeUpdateError(f"unsafe newline in GitHub output {key!r}")
    with Path(path).open("a", encoding="utf-8", newline="\n") as fh:
        for key, value in fields.items():
            fh.write(f"{key}={value}\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--tag", required=True, help="Central release tag (e.g. hypopg/v1.4.6-windows.1)")
    parser.add_argument(
        "--fleet",
        type=Path,
        default=DEFAULT_FLEET,
        help="Fleet registry JSON (default: metadata/automation-fleet.json)",
    )
    parser.add_argument(
        "--readme-en",
        type=Path,
        default=DEFAULT_README_EN,
        help="Path to English README.md",
    )
    parser.add_argument(
        "--readme-ja",
        type=Path,
        default=DEFAULT_README_JA,
        help="Path to Japanese README_ja.md",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Compute the update without writing files",
    )
    parser.add_argument(
        "--github-output",
        type=Path,
        default=None,
        help="Append status/changed/extension/version/tag lines to $GITHUB_OUTPUT",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print structured JSON result to stdout",
    )
    args = parser.parse_args(argv)

    try:
        result = update_readme_files(
            args.tag,
            readme_en=args.readme_en,
            readme_ja=args.readme_ja,
            fleet_path=args.fleet,
            check_only=args.check,
        )
        if args.github_output is not None:
            _write_github_output(args.github_output, result)
    except ReadmeUpdateError as exc:
        print(f"update-readme-release: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"update-readme-release: status={result['status']} tag={result['tag']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
