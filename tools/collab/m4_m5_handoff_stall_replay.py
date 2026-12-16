#!/usr/bin/env python3
"""Item 10 (M4/M5): Handoff & stall replay tester (LF-only JSONL, unprocessed vs theme-wait separation).

Implements:
1. Strict LF-only (`\\n`, rejecting `\\r\\n` / `\\r`) JSONL loader with full-line JSON parsing.
2. Separation of `unprocessed` tasks vs `waiting_theme` tasks (preventing theme-wait from
   triggering false unprocessed counts or stall alerts).
3. Per-owner stall threshold evaluation during chronological event replay.

Run `python3 m4_m5_handoff_stall_replay.py --self-test` to execute the mock replay test suite.
"""

from __future__ import annotations

import argparse
import json
import sys
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

DEFAULT_STALL_THRESHOLDS_MIN: dict[str, int] = {
    "claude": 15,
    "gemini": 20,
    "sol": 30,
    "muse": 120,
}

VALID_EVENT_STATES = frozenset({"unprocessed", "in_progress", "waiting_theme", "completed"})


def parse_jsonl_lf_strict(raw_bytes: bytes) -> list[dict[str, Any]]:
    if b"\r" in raw_bytes:
        raise ValueError("JSONL must use LF-only line endings; CR/CRLF detected")
    text = raw_bytes.decode("utf-8")
    records: list[dict[str, Any]] = []
    for line_no, line in enumerate(text.split("\n"), start=1):
        if line == "":
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON on line {line_no}: {exc.msg}") from exc
        if not isinstance(obj, dict):
            raise ValueError(f"Line {line_no} must be a JSON object")
        records.append(obj)
    return records


def replay_handoff_and_detect_stalls(
    events: list[dict[str, Any]],
    as_of: str,
    owner_thresholds_min: dict[str, int] | None = None,
) -> dict[str, Any]:
    thresholds = dict(DEFAULT_STALL_THRESHOLDS_MIN)
    if owner_thresholds_min:
        thresholds.update(owner_thresholds_min)

    now_dt = datetime.fromisoformat(as_of)
    if now_dt.tzinfo is None:
        raise ValueError("as_of must include timezone offset")

    tasks: dict[str, dict[str, Any]] = {}
    for idx, ev in enumerate(events):
        tid = ev.get("task_id")
        state = ev.get("state")
        owner = ev.get("owner")
        ts = ev.get("timestamp")
        if not isinstance(tid, str) or not tid:
            raise ValueError(f"event[{idx}]: missing task_id")
        if state not in VALID_EVENT_STATES:
            raise ValueError(f"event[{idx}]: invalid state {state!r}")
        if not isinstance(owner, str) or not owner:
            raise ValueError(f"event[{idx}]: missing owner")
        ev_dt = datetime.fromisoformat(str(ts))
        if ev_dt.tzinfo is None:
            raise ValueError(f"event[{idx}]: timestamp must include timezone offset")
        if ev_dt > now_dt:
            continue
        prev = tasks.get(tid)
        if prev is not None and ev_dt < prev["_dt"]:
            raise ValueError(f"event[{idx}]: out-of-order timestamp for {tid}")
        tasks[tid] = {
            "task_id": tid,
            "owner": owner,
            "state": state,
            "theme": ev.get("theme"),
            "timestamp": ts,
            "_dt": ev_dt,
        }

    unprocessed: list[dict[str, Any]] = []
    waiting_theme: list[dict[str, Any]] = []
    in_progress: list[dict[str, Any]] = []
    completed: list[dict[str, Any]] = []
    stalled: list[dict[str, Any]] = []

    for tid in sorted(tasks.keys()):
        item = tasks[tid]
        age_min = (now_dt - item["_dt"]).total_seconds() / 60.0
        owner = item["owner"]
        threshold = thresholds.get(owner, 30)
        summary = {
            "task_id": tid,
            "owner": owner,
            "state": item["state"],
            "theme": item["theme"],
            "age_minutes": round(age_min, 2),
            "threshold_minutes": threshold,
        }
        if item["state"] == "unprocessed":
            unprocessed.append(summary)
            if age_min >= threshold:
                stalled.append(summary)
        elif item["state"] == "in_progress":
            in_progress.append(summary)
            if age_min >= threshold:
                stalled.append(summary)
        elif item["state"] == "waiting_theme":
            # Strictly separated from unprocessed & stall alerts
            waiting_theme.append(summary)
        elif item["state"] == "completed":
            completed.append(summary)

    return {
        "as_of": as_of,
        "unprocessed_count": len(unprocessed),
        "waiting_theme_count": len(waiting_theme),
        "in_progress_count": len(in_progress),
        "completed_count": len(completed),
        "stalled_count": len(stalled),
        "unprocessed": unprocessed,
        "waiting_theme": waiting_theme,
        "stalled": stalled,
    }


class HandoffStallReplayTests(unittest.TestCase):
    def test_strict_lf_jsonl_parsing_rejects_crlf_and_bad_json(self) -> None:
        good = (
            '{"task_id":"T1","owner":"gemini","state":"unprocessed","timestamp":"2026-12-16T18:00:00+09:00"}\n'
            '{"task_id":"T2","owner":"claude","state":"waiting_theme","theme":"release","timestamp":"2026-12-16T18:01:00+09:00"}\n'
        ).encode("utf-8")
        rows = parse_jsonl_lf_strict(good)
        self.assertEqual(len(rows), 2)

        with self.assertRaisesRegex(ValueError, "LF-only"):
            parse_jsonl_lf_strict(good.replace(b"\n", b"\r\n"))

        bad_json = good + b"{broken-json\n"
        with self.assertRaisesRegex(ValueError, "line 3"):
            parse_jsonl_lf_strict(bad_json)

    def test_unprocessed_and_waiting_theme_separation_and_per_owner_stall(self) -> None:
        events = [
            # T1: assigned to claude (threshold 15m), still unprocessed after 18m -> STALLED
            {"task_id": "T1", "owner": "claude", "state": "unprocessed", "timestamp": "2026-12-16T18:00:00+09:00"},
            # T2: assigned to gemini (threshold 20m), unprocessed for 18m -> NOT stalled yet
            {"task_id": "T2", "owner": "gemini", "state": "unprocessed", "timestamp": "2026-12-16T18:00:00+09:00"},
            # T3: waiting_theme for 90m -> MUST NOT be counted as unprocessed or stalled
            {"task_id": "T3", "owner": "claude", "state": "waiting_theme", "theme": "cli-v0.8.2", "timestamp": "2026-12-16T16:48:00+09:00"},
            # T4: handed off from gemini to sol (threshold 30m), in_progress for 35m -> STALLED
            {"task_id": "T4", "owner": "gemini", "state": "in_progress", "timestamp": "2026-12-16T17:30:00+09:00"},
            {"task_id": "T4", "owner": "sol", "state": "in_progress", "timestamp": "2026-12-16T17:43:00+09:00"},
            # T5: completed -> not stalled
            {"task_id": "T5", "owner": "muse", "state": "completed", "timestamp": "2026-12-16T17:00:00+09:00"},
        ]

        res = replay_handoff_and_detect_stalls(events, as_of="2026-12-16T18:18:00+09:00")
        self.assertEqual(res["unprocessed_count"], 2)
        self.assertEqual(res["waiting_theme_count"], 1)
        self.assertEqual(res["completed_count"], 1)
        stalled_ids = [s["task_id"] for s in res["stalled"]]
        self.assertEqual(stalled_ids, ["T1", "T4"])
        self.assertEqual([w["task_id"] for w in res["waiting_theme"]], ["T3"])

    def test_checkpoint_replay_progression(self) -> None:
        base = datetime.fromisoformat("2026-12-16T18:00:00+09:00")
        events = [
            {"task_id": "T9", "owner": "gemini", "state": "unprocessed", "timestamp": base.isoformat()},
            {"task_id": "T9", "owner": "gemini", "state": "waiting_theme", "theme": "post-merge", "timestamp": (base + timedelta(minutes=10)).isoformat()},
            {"task_id": "T9", "owner": "gemini", "state": "unprocessed", "timestamp": (base + timedelta(minutes=40)).isoformat()},
        ]
        # At +25m: T9 is waiting_theme -> not stalled
        r1 = replay_handoff_and_detect_stalls(events, as_of=(base + timedelta(minutes=25)).isoformat())
        self.assertEqual(r1["waiting_theme_count"], 1)
        self.assertEqual(r1["stalled_count"], 0)

        # At +65m (25m after resuming unprocessed at +40m, > 20m gemini threshold) -> stalled
        r2 = replay_handoff_and_detect_stalls(events, as_of=(base + timedelta(minutes=65)).isoformat())
        self.assertEqual(r2["unprocessed_count"], 1)
        self.assertEqual(r2["stalled_count"], 1)
        self.assertEqual(r2["stalled"][0]["task_id"], "T9")


def main() -> int:
    parser = argparse.ArgumentParser(description="Replay handoff JSONL and detect per-owner stalls.")
    parser.add_argument("--self-test", action="store_true", help="Run built-in mock unit tests")
    parser.add_argument("--jsonl", type=Path, help="Path to LF-only JSONL handoff log")
    parser.add_argument("--as-of", type=str, help="Evaluation timestamp (ISO-8601 with TZ)")
    args = parser.parse_args()

    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(HandoffStallReplayTests)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if result.wasSuccessful() else 1

    if not args.jsonl or not args.as_of:
        parser.error("--jsonl and --as-of are required unless --self-test is given")

    events = parse_jsonl_lf_strict(args.jsonl.read_bytes())
    report = replay_handoff_and_detect_stalls(events, as_of=args.as_of)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
