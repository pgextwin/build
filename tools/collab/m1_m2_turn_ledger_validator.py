#!/usr/bin/env python3
"""Item 8 (M1/M2): Turn ledger, approval-wait, and reported-state diff validator.

Validates:
1. Turn ledger entries (target, stage, owner, next_action, evidence, release_condition, state, updated_at).
2. Approval-wait lifecycle (approval_first_seen_at, approval_decision, resume_confirmed_at monotonic check).
3. Diff-only notification against previously reported state (suppressing unchanged entries).

Run `python3 m1_m2_turn_ledger_validator.py --self-test` to execute the mock test suite.
"""

from __future__ import annotations

import argparse
import json
import sys
import unittest
from datetime import datetime
from pathlib import Path
from typing import Any

REQUIRED_LEDGER_FIELDS = (
    "target",
    "stage",
    "owner",
    "next_action",
    "evidence",
    "release_condition",
    "state",
    "updated_at",
)

VALID_STATES = frozenset({"active", "waiting_approval", "blocked", "completed"})
VALID_APPROVAL_DECISIONS = frozenset({"pending", "approved", "denied", "escalated"})
DIFF_TRACKED_FIELDS = (
    "stage",
    "owner",
    "next_action",
    "evidence",
    "release_condition",
    "state",
    "approval_decision",
    "resume_confirmed_at",
)


def parse_iso_tz(value: Any, field_name: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty ISO-8601 string")
    try:
        dt = datetime.fromisoformat(value)
    except ValueError as exc:
        raise ValueError(f"{field_name} is not valid ISO-8601: {value!r}") from exc
    if dt.tzinfo is None:
        raise ValueError(f"{field_name} must include timezone offset: {value!r}")
    return dt


def validate_ledger_entry(entry: dict[str, Any], index: int) -> list[str]:
    errors: list[str] = []
    prefix = f"entry[{index}]"
    if not isinstance(entry, dict):
        return [f"{prefix}: must be a JSON object"]

    for field in REQUIRED_LEDGER_FIELDS:
        val = entry.get(field)
        if field == "evidence":
            if not isinstance(val, list) or not val or not all(isinstance(x, str) and x.strip() for x in val):
                errors.append(f"{prefix}.evidence: must be a non-empty list of non-empty strings")
        elif not isinstance(val, str) or not val.strip():
            errors.append(f"{prefix}.{field}: required non-empty string")

    state = entry.get("state")
    if isinstance(state, str) and state not in VALID_STATES:
        errors.append(f"{prefix}.state: invalid value {state!r} (expected one of {sorted(VALID_STATES)})")

    if isinstance(entry.get("updated_at"), str) and entry.get("updated_at").strip():
        try:
            parse_iso_tz(entry["updated_at"], f"{prefix}.updated_at")
        except ValueError as exc:
            errors.append(str(exc))

    approval_first_seen = entry.get("approval_first_seen_at")
    approval_decision = entry.get("approval_decision")
    resume_confirmed = entry.get("resume_confirmed_at")

    if state == "waiting_approval":
        if not approval_first_seen:
            errors.append(f"{prefix}.approval_first_seen_at: required when state=='waiting_approval'")
        else:
            try:
                parse_iso_tz(approval_first_seen, f"{prefix}.approval_first_seen_at")
            except ValueError as exc:
                errors.append(str(exc))
        if approval_decision not in VALID_APPROVAL_DECISIONS:
            errors.append(
                f"{prefix}.approval_decision: required valid decision when state=='waiting_approval' "
                f"(got {approval_decision!r})"
            )
        if approval_decision == "approved" and not resume_confirmed:
            errors.append(
                f"{prefix}.resume_confirmed_at: required once approval_decision=='approved'"
            )
    elif approval_first_seen is not None or approval_decision is not None or resume_confirmed is not None:
        # Transitioned out of waiting_approval (e.g. resumed to active/completed)
        if approval_decision is not None and approval_decision not in VALID_APPROVAL_DECISIONS:
            errors.append(f"{prefix}.approval_decision: invalid value {approval_decision!r}")
        if approval_decision == "approved" and state == "active" and not resume_confirmed:
            errors.append(
                f"{prefix}.resume_confirmed_at: required when resuming to active after approval"
            )

    if approval_first_seen and resume_confirmed:
        try:
            t_first = parse_iso_tz(approval_first_seen, f"{prefix}.approval_first_seen_at")
            t_resume = parse_iso_tz(resume_confirmed, f"{prefix}.resume_confirmed_at")
            if t_resume < t_first:
                errors.append(
                    f"{prefix}.resume_confirmed_at ({resume_confirmed}) precedes "
                    f"approval_first_seen_at ({approval_first_seen})"
                )
        except ValueError as exc:
            errors.append(str(exc))

    return errors


def validate_ledger(entries: list[dict[str, Any]]) -> dict[str, Any]:
    if not isinstance(entries, list):
        return {"ok": False, "errors": ["ledger root must be a JSON array"], "entry_count": 0}
    errors: list[str] = []
    seen_targets: set[str] = set()
    for idx, entry in enumerate(entries):
        errors.extend(validate_ledger_entry(entry, idx))
        if isinstance(entry, dict) and isinstance(entry.get("target"), str):
            target = entry["target"]
            if target in seen_targets:
                errors.append(f"entry[{idx}].target: duplicate target {target!r}")
            seen_targets.add(target)
    return {"ok": len(errors) == 0, "errors": errors, "entry_count": len(entries)}


def compute_reported_state_diff(
    previous_reported: list[dict[str, Any]],
    current_ledger: list[dict[str, Any]],
) -> dict[str, Any]:
    prev_map = {e["target"]: e for e in previous_reported}
    curr_map = {e["target"]: e for e in current_ledger}

    notifications: list[dict[str, Any]] = []
    suppressed_targets: list[str] = []

    for target in sorted(curr_map.keys()):
        curr = curr_map[target]
        if target not in prev_map:
            notifications.append({"target": target, "kind": "ADDED", "current": curr})
            continue
        prev = prev_map[target]
        changed_fields: dict[str, dict[str, Any]] = {}
        for field in DIFF_TRACKED_FIELDS:
            if prev.get(field) != curr.get(field):
                changed_fields[field] = {"before": prev.get(field), "after": curr.get(field)}
        if changed_fields:
            notifications.append(
                {"target": target, "kind": "CHANGED", "changed_fields": changed_fields}
            )
        else:
            suppressed_targets.append(target)

    for target in sorted(prev_map.keys() - curr_map.keys()):
        notifications.append({"target": target, "kind": "REMOVED", "previous": prev_map[target]})

    return {
        "has_diff": len(notifications) > 0,
        "notification_count": len(notifications),
        "suppressed_count": len(suppressed_targets),
        "suppressed_targets": suppressed_targets,
        "notifications": notifications,
    }


class TurnLedgerValidatorTests(unittest.TestCase):
    def _sample_active(self, target: str = "build#1025") -> dict[str, Any]:
        return {
            "target": target,
            "stage": "ci-verification",
            "owner": "gemini",
            "next_action": "poll check-runs at 60s interval",
            "evidence": ["commit:d4221497", "check_runs:34/34 success"],
            "release_condition": "all 34 checks green and PR body updated",
            "state": "active",
            "updated_at": "2026-12-16T18:27:00+09:00",
        }

    def test_valid_active_and_waiting_approval_entries(self) -> None:
        waiting = {
            "target": "catalog#676",
            "stage": "merge-approval",
            "owner": "muse",
            "next_action": "approve and merge PR #676",
            "evidence": ["commit:313db8dd", "ci:5 success / 5 skipped"],
            "release_condition": "Muse review approval",
            "state": "waiting_approval",
            "updated_at": "2026-12-16T18:00:00+09:00",
            "approval_first_seen_at": "2026-12-16T17:55:00+09:00",
            "approval_decision": "pending",
        }
        res = validate_ledger([self._sample_active(), waiting])
        self.assertTrue(res["ok"], res["errors"])
        self.assertEqual(res["entry_count"], 2)

    def test_missing_required_fields_rejected(self) -> None:
        bad = self._sample_active()
        bad["evidence"] = []
        del bad["release_condition"]
        res = validate_ledger([bad])
        self.assertFalse(res["ok"])
        self.assertTrue(any("evidence" in e for e in res["errors"]))
        self.assertTrue(any("release_condition" in e for e in res["errors"]))

    def test_waiting_approval_requires_first_seen_and_decision(self) -> None:
        bad = self._sample_active("build#999")
        bad["state"] = "waiting_approval"
        res = validate_ledger([bad])
        self.assertFalse(res["ok"])
        self.assertTrue(any("approval_first_seen_at" in e for e in res["errors"]))
        self.assertTrue(any("approval_decision" in e for e in res["errors"]))

    def test_resume_confirmation_monotonic_and_required(self) -> None:
        resumed_missing = self._sample_active("build#1025")
        resumed_missing["approval_first_seen_at"] = "2026-12-16T17:00:00+09:00"
        resumed_missing["approval_decision"] = "approved"
        res1 = validate_ledger([resumed_missing])
        self.assertFalse(res1["ok"])
        self.assertTrue(any("resume_confirmed_at" in e for e in res1["errors"]))

        resumed_backwards = dict(resumed_missing)
        resumed_backwards["resume_confirmed_at"] = "2026-12-16T16:59:00+09:00"
        res2 = validate_ledger([resumed_backwards])
        self.assertFalse(res2["ok"])
        self.assertTrue(any("precedes" in e for e in res2["errors"]))

        resumed_ok = dict(resumed_missing)
        resumed_ok["resume_confirmed_at"] = "2026-12-16T17:05:00+09:00"
        res3 = validate_ledger([resumed_ok])
        self.assertTrue(res3["ok"], res3["errors"])

    def test_duplicate_target_rejected(self) -> None:
        res = validate_ledger([self._sample_active("build#1025"), self._sample_active("build#1025")])
        self.assertFalse(res["ok"])
        self.assertTrue(any("duplicate target" in e for e in res["errors"]))

    def test_reported_state_diff_suppresses_unchanged(self) -> None:
        e1 = self._sample_active("build#1025")
        e2 = self._sample_active("catalog#676")
        prev = [e1, e2]

        e1_same_only_timestamp = dict(e1, updated_at="2026-12-16T18:30:00+09:00")
        e2_changed = dict(e2, stage="ready-to-merge", state="completed")
        e3_added = self._sample_active("catalog#679")

        diff = compute_reported_state_diff(prev, [e1_same_only_timestamp, e2_changed, e3_added])
        self.assertTrue(diff["has_diff"])
        self.assertEqual(diff["suppressed_targets"], ["build#1025"])
        self.assertEqual(diff["notification_count"], 2)
        kinds = {n["target"]: n["kind"] for n in diff["notifications"]}
        self.assertEqual(kinds, {"catalog#676": "CHANGED", "catalog#679": "ADDED"})


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate turn ledger and compute reported-state diff.")
    parser.add_argument("--self-test", action="store_true", help="Run built-in mock unit tests")
    parser.add_argument("--ledger", type=Path, help="Path to current turn ledger JSON")
    parser.add_argument("--previous-reported", type=Path, help="Optional previous reported ledger JSON")
    args = parser.parse_args()

    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(TurnLedgerValidatorTests)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if result.wasSuccessful() else 1

    if not args.ledger:
        parser.error("--ledger is required unless --self-test is given")

    current = json.loads(args.ledger.read_text(encoding="utf-8"))
    validation = validate_ledger(current)
    output: dict[str, Any] = {"validation": validation}
    if args.previous_reported and validation["ok"]:
        previous = json.loads(args.previous_reported.read_text(encoding="utf-8"))
        output["diff"] = compute_reported_state_diff(previous, current)
    print(json.dumps(output, ensure_ascii=False, indent=2))
    return 0 if validation["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
