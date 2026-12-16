#!/usr/bin/env python3
"""Item 11 (M6): Board sync before/after JSON diff inspector & stale-overwrite guard.

Validates:
1. Only actor-owned fields are modified (`UNOWNED_FIELD_MUTATION` otherwise).
2. Stale overwrite prevention: rejects updates where incoming `updated_jst` <= existing `updated_jst`
   or incoming `revision` < existing `revision`.
3. Full recursive before/after JSON diff audit and strict `updated_jst` (+09:00) forward progression.

Run `python3 m6_board_sync_diff_guard.py --self-test` to execute the mock test suite.
"""

from __future__ import annotations

import argparse
import json
import sys
import unittest
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any

JST = timezone(timedelta(hours=9))


def parse_jst(value: Any, label: str) -> datetime:
    if not isinstance(value, str) or not value.endswith("+09:00"):
        raise ValueError(f"{label} must be an ISO-8601 JST (+09:00) timestamp, got {value!r}")
    dt = datetime.fromisoformat(value)
    if dt.utcoffset() != timedelta(hours=9):
        raise ValueError(f"{label} offset must be +09:00, got {value!r}")
    return dt


def recursive_json_diff(before: Any, after: Any, prefix: str = "") -> list[dict[str, Any]]:
    diffs: list[dict[str, Any]] = []
    if type(before) is not type(after):
        diffs.append({"path": prefix or "$", "kind": "CHANGED", "before": before, "after": after})
        return diffs
    if isinstance(before, dict):
        all_keys = sorted(set(before.keys()) | set(after.keys()))
        for k in all_keys:
            path = f"{prefix}.{k}" if prefix else k
            if k not in before:
                diffs.append({"path": path, "kind": "ADDED", "after": after[k]})
            elif k not in after:
                diffs.append({"path": path, "kind": "REMOVED", "before": before[k]})
            else:
                diffs.extend(recursive_json_diff(before[k], after[k], path))
        return diffs
    if before != after:
        diffs.append({"path": prefix or "$", "kind": "CHANGED", "before": before, "after": after})
    return diffs


def _extract_item_field(path: str) -> tuple[str | None, str]:
    """Extract (item_id_or_None, field_name) from diff path like 'items.build#1025.ci_status'."""
    parts = path.split(".")
    if len(parts) >= 3 and parts[0] == "items":
        return parts[1], parts[2]
    return None, parts[0]


def inspect_board_sync(
    before: dict[str, Any],
    after: dict[str, Any],
    owned_item_fields: set[str],
    owned_root_fields: set[str] | None = None,
) -> dict[str, Any]:
    allowed_root = set(owned_root_fields or {"updated_jst"})
    allowed_item = set(owned_item_fields) | {"updated_jst"}

    diffs = recursive_json_diff(before, after)
    errors: list[str] = []

    if not diffs:
        return {
            "ok": True,
            "no_op": True,
            "diff_count": 0,
            "diffs": [],
            "errors": [],
        }

    # 1. Root updated_jst must strictly advance when any diff exists
    try:
        before_root_ts = parse_jst(before.get("updated_jst"), "before.updated_jst")
        after_root_ts = parse_jst(after.get("updated_jst"), "after.updated_jst")
        if after_root_ts <= before_root_ts:
            errors.append(
                f"STALE_OVERWRITE_REJECTED: root updated_jst did not advance "
                f"({before.get('updated_jst')} -> {after.get('updated_jst')})"
            )
    except ValueError as exc:
        errors.append(str(exc))

    # 2. Check every diff path is within owned fields
    touched_items: set[str] = set()
    for d in diffs:
        item_id, field = _extract_item_field(d["path"])
        if item_id is None:
            if field not in allowed_root:
                errors.append(f"UNOWNED_FIELD_MUTATION: root.{field} ({d['path']})")
        else:
            touched_items.add(item_id)
            if field not in allowed_item:
                errors.append(f"UNOWNED_FIELD_MUTATION: items.{item_id}.{field} ({d['path']})")

    # 3. For every touched existing item, prevent stale overwrite (updated_jst & revision)
    before_items = before.get("items", {})
    after_items = after.get("items", {})
    for item_id in sorted(touched_items):
        if item_id in before_items and item_id in after_items:
            b_item = before_items[item_id]
            a_item = after_items[item_id]
            try:
                b_ts = parse_jst(b_item.get("updated_jst"), f"before.items.{item_id}.updated_jst")
                a_ts = parse_jst(a_item.get("updated_jst"), f"after.items.{item_id}.updated_jst")
                if a_ts <= b_ts:
                    errors.append(
                        f"STALE_OVERWRITE_REJECTED: items.{item_id}.updated_jst did not advance "
                        f"({b_item.get('updated_jst')} -> {a_item.get('updated_jst')})"
                    )
            except ValueError as exc:
                errors.append(str(exc))

            if "revision" in b_item and "revision" in a_item:
                if int(a_item["revision"]) < int(b_item["revision"]):
                    errors.append(
                        f"STALE_OVERWRITE_REJECTED: items.{item_id}.revision regressed "
                        f"({b_item['revision']} -> {a_item['revision']})"
                    )

    return {
        "ok": len(errors) == 0,
        "no_op": False,
        "diff_count": len(diffs),
        "touched_items": sorted(touched_items),
        "diffs": diffs,
        "errors": errors,
    }


class BoardSyncDiffGuardTests(unittest.TestCase):
    def _base_board(self) -> dict[str, Any]:
        return {
            "updated_jst": "2026-12-16T18:00:00+09:00",
            "schema_version": 1,
            "items": {
                "build#1025": {
                    "ci_status": "in_progress",
                    "head_sha": "35f33885",
                    "revision": 3,
                    "owner_decision": "pending",
                    "updated_jst": "2026-12-16T17:58:00+09:00",
                }
            },
        }

    def test_owned_fields_update_and_jst_advancement_passes(self) -> None:
        before = self._base_board()
        after = json.loads(json.dumps(before))
        after["updated_jst"] = "2026-12-16T18:28:00+09:00"
        after["items"]["build#1025"]["ci_status"] = "success"
        after["items"]["build#1025"]["head_sha"] = "d4221497"
        after["items"]["build#1025"]["revision"] = 4
        after["items"]["build#1025"]["updated_jst"] = "2026-12-16T18:27:38+09:00"

        res = inspect_board_sync(before, after, owned_item_fields={"ci_status", "head_sha", "revision"})
        self.assertTrue(res["ok"], res["errors"])
        self.assertEqual(res["diff_count"], 5)
        self.assertEqual(res["touched_items"], ["build#1025"])

    def test_unowned_field_mutation_rejected(self) -> None:
        before = self._base_board()
        after = json.loads(json.dumps(before))
        after["updated_jst"] = "2026-12-16T18:28:00+09:00"
        after["items"]["build#1025"]["owner_decision"] = "merged"
        after["items"]["build#1025"]["updated_jst"] = "2026-12-16T18:28:00+09:00"

        res = inspect_board_sync(before, after, owned_item_fields={"ci_status", "head_sha", "revision"})
        self.assertFalse(res["ok"])
        self.assertTrue(any("UNOWNED_FIELD_MUTATION" in e and "owner_decision" in e for e in res["errors"]))

    def test_stale_overwrite_timestamp_and_revision_rejected(self) -> None:
        before = self._base_board()
        after = json.loads(json.dumps(before))
        after["updated_jst"] = "2026-12-16T18:00:00+09:00"  # did not advance
        after["items"]["build#1025"]["ci_status"] = "failure"
        after["items"]["build#1025"]["revision"] = 2  # regressed from 3 -> 2
        after["items"]["build#1025"]["updated_jst"] = "2026-12-16T17:50:00+09:00"  # older

        res = inspect_board_sync(before, after, owned_item_fields={"ci_status", "head_sha", "revision"})
        self.assertFalse(res["ok"])
        self.assertEqual(sum(1 for e in res["errors"] if "STALE_OVERWRITE_REJECTED" in e), 3)

    def test_noop_board_sync_passes_without_requiring_timestamp_bump(self) -> None:
        before = self._base_board()
        after = json.loads(json.dumps(before))
        res = inspect_board_sync(before, after, owned_item_fields={"ci_status", "head_sha"})
        self.assertTrue(res["ok"])
        self.assertTrue(res["no_op"])
        self.assertEqual(res["diff_count"], 0)


def main() -> int:
    parser = argparse.ArgumentParser(description="Inspect before/after board JSON diff and guard ownership/staleness.")
    parser.add_argument("--self-test", action="store_true", help="Run built-in mock unit tests")
    parser.add_argument("--before", type=Path, help="Board JSON before sync")
    parser.add_argument("--after", type=Path, help="Board JSON after sync")
    parser.add_argument("--owned-fields", type=str, default="ci_status,head_sha,revision", help="Comma-separated owned item fields")
    args = parser.parse_args()

    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(BoardSyncDiffGuardTests)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if result.wasSuccessful() else 1

    if not args.before or not args.after:
        parser.error("--before and --after are required unless --self-test is given")

    before = json.loads(args.before.read_text(encoding="utf-8"))
    after = json.loads(args.after.read_text(encoding="utf-8"))
    owned = {f.strip() for f in args.owned_fields.split(",") if f.strip()}
    report = inspect_board_sync(before, after, owned_item_fields=owned)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
