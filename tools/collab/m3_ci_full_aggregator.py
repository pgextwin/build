#!/usr/bin/env python3
"""Item 9 (M3): Full-page CI check/job aggregator with early failure alert and ETag polling log.

Implements:
1. Full pagination across all pages (never truncating at page 1).
2. Job ID uniqueness check + strict comparison against reported `total_count`.
3. Early failure alerting while explicitly flagging `aggregation_complete: false` when jobs are pending
   or pagination is incomplete.
4. ETag conditional polling log (`304 Not Modified` vs `200 OK`) and state-transition diff notification.

Run `python3 m3_ci_full_aggregator.py --self-test` to execute the mock test suite.
"""

from __future__ import annotations

import argparse
import json
import sys
import unittest
from dataclasses import dataclass
from typing import Any, Callable

FAILURE_CONCLUSIONS = frozenset({"failure", "timed_out", "cancelled", "action_required"})
PENDING_STATUSES = frozenset({"queued", "in_progress", "waiting", "pending", "requested"})


@dataclass
class PageResponse:
    status_code: int
    etag: str | None
    total_count: int | None
    items: list[dict[str, Any]]
    has_next: bool


def aggregate_paginated_jobs(
    fetch_page: Callable[[int, str | None], PageResponse],
    previous_etags: dict[int, str] | None = None,
    previous_snapshot: dict[int, dict[str, Any]] | None = None,
    poll_timestamp: str = "2026-12-16T18:00:00+09:00",
) -> dict[str, Any]:
    prev_etags = dict(previous_etags or {})
    prev_snap = dict(previous_snapshot or {})
    etag_log: list[dict[str, Any]] = []
    new_etags: dict[int, str] = dict(prev_etags)

    seen_ids: set[int] = set()
    duplicate_ids: list[int] = []
    jobs_by_id: dict[int, dict[str, Any]] = {}
    reported_total: int | None = None
    not_modified_pages: list[int] = []

    page = 1
    while True:
        sent_etag = prev_etags.get(page)
        resp = fetch_page(page, sent_etag)
        etag_log.append(
            {
                "timestamp": poll_timestamp,
                "page": page,
                "if_none_match": sent_etag,
                "status_code": resp.status_code,
                "response_etag": resp.etag,
            }
        )
        if resp.etag:
            new_etags[page] = resp.etag

        if resp.status_code == 304:
            not_modified_pages.append(page)
            if not resp.has_next:
                break
            page += 1
            continue

        if resp.status_code != 200:
            raise RuntimeError(f"Unexpected HTTP status {resp.status_code} on page {page}")

        if reported_total is None and resp.total_count is not None:
            reported_total = resp.total_count

        for item in resp.items:
            jid = int(item["id"])
            if jid in seen_ids:
                duplicate_ids.append(jid)
            else:
                seen_ids.add(jid)
                jobs_by_id[jid] = item

        if not resp.has_next:
            break
        page += 1

    # If all pages returned 304, reuse previous snapshot explicitly marked as not_modified.
    all_not_modified = len(not_modified_pages) == page and len(jobs_by_id) == 0
    effective_jobs = prev_snap if all_not_modified else jobs_by_id

    counts_by_state: dict[str, int] = {}
    failures: list[dict[str, Any]] = []
    pending_count = 0
    completed_count = 0

    for jid in sorted(effective_jobs.keys()):
        job = effective_jobs[jid]
        status = job.get("status", "unknown")
        conclusion = job.get("conclusion")
        key = conclusion if conclusion else status
        counts_by_state[key] = counts_by_state.get(key, 0) + 1
        if status in PENDING_STATUSES or conclusion is None:
            pending_count += 1
        else:
            completed_count += 1
        if conclusion in FAILURE_CONCLUSIONS:
            failures.append({"id": jid, "name": job.get("name"), "conclusion": conclusion})

    total_match = (
        True if all_not_modified else (reported_total is not None and len(effective_jobs) == reported_total)
    )
    integrity_errors: list[str] = []
    if duplicate_ids:
        integrity_errors.append(f"DUPLICATE_JOB_ID:{sorted(set(duplicate_ids))}")
    if not total_match:
        integrity_errors.append(
            f"TOTAL_COUNT_MISMATCH:reported={reported_total},unique_collected={len(effective_jobs)}"
        )

    aggregation_complete = (len(integrity_errors) == 0) and (pending_count == 0)
    early_failure_alert = len(failures) > 0

    # Compute diff against previous snapshot
    diffs: list[dict[str, Any]] = []
    if not all_not_modified:
        for jid, job in sorted(effective_jobs.items()):
            prev = prev_snap.get(jid)
            curr_sig = (job.get("status"), job.get("conclusion"))
            prev_sig = (prev.get("status"), prev.get("conclusion")) if prev else None
            if prev_sig != curr_sig:
                diffs.append(
                    {
                        "id": jid,
                        "name": job.get("name"),
                        "before": prev_sig,
                        "after": curr_sig,
                    }
                )

    return {
        "pages_fetched": page,
        "all_not_modified": all_not_modified,
        "reported_total_count": reported_total,
        "unique_job_count": len(effective_jobs),
        "duplicate_job_ids": sorted(set(duplicate_ids)),
        "total_count_matched": total_match,
        "integrity_errors": integrity_errors,
        "counts_by_state": counts_by_state,
        "completed_count": completed_count,
        "pending_count": pending_count,
        "aggregation_complete": aggregation_complete,
        "early_failure_alert": early_failure_alert,
        "failures": failures,
        "diff_count": len(diffs),
        "diffs": diffs,
        "etag_log": etag_log,
        "next_etags": new_etags,
        "snapshot": effective_jobs,
    }


class CiFullAggregatorTests(unittest.TestCase):
    def test_full_pagination_250_jobs_all_success(self) -> None:
        all_jobs = [
            {"id": 1000 + i, "name": f"job-{i}", "status": "completed", "conclusion": "success"}
            for i in range(250)
        ]

        def fetch(page: int, _etag: str | None) -> PageResponse:
            start = (page - 1) * 100
            chunk = all_jobs[start : start + 100]
            return PageResponse(
                status_code=200,
                etag=f'"etag-p{page}-v1"',
                total_count=250,
                items=chunk,
                has_next=(start + 100 < len(all_jobs)),
            )

        res = aggregate_paginated_jobs(fetch)
        self.assertEqual(res["pages_fetched"], 3)
        self.assertEqual(res["unique_job_count"], 250)
        self.assertTrue(res["total_count_matched"])
        self.assertTrue(res["aggregation_complete"])
        self.assertFalse(res["early_failure_alert"])
        self.assertEqual(res["integrity_errors"], [])
        self.assertEqual(len(res["etag_log"]), 3)

    def test_duplicate_job_id_and_total_count_mismatch_detected(self) -> None:
        pages = {
            1: PageResponse(
                200, '"e1"', 3,
                [
                    {"id": 1, "name": "a", "status": "completed", "conclusion": "success"},
                    {"id": 2, "name": "b", "status": "completed", "conclusion": "success"},
                ],
                has_next=True,
            ),
            2: PageResponse(
                200, '"e2"', 3,
                [
                    {"id": 2, "name": "b", "status": "completed", "conclusion": "success"},
                ],
                has_next=False,
            ),
        }
        res = aggregate_paginated_jobs(lambda p, _e: pages[p])
        self.assertEqual(res["duplicate_job_ids"], [2])
        self.assertFalse(res["total_count_matched"])
        self.assertFalse(res["aggregation_complete"])
        self.assertEqual(len(res["integrity_errors"]), 2)

    def test_early_failure_alert_with_incomplete_aggregation_flag(self) -> None:
        resp = PageResponse(
            200, '"e1"', 3,
            [
                {"id": 10, "name": "system_stats pg18", "status": "completed", "conclusion": "failure"},
                {"id": 11, "name": "anon pg19", "status": "in_progress", "conclusion": None},
                {"id": 12, "name": "resolver", "status": "completed", "conclusion": "success"},
            ],
            has_next=False,
        )
        res = aggregate_paginated_jobs(lambda _p, _e: resp)
        self.assertTrue(res["early_failure_alert"])
        self.assertFalse(res["aggregation_complete"])
        self.assertEqual(res["pending_count"], 1)
        self.assertEqual(res["completed_count"], 2)
        self.assertEqual(len(res["failures"]), 1)

    def test_etag_304_not_modified_and_200_diff_notification(self) -> None:
        state = {"version": 1}

        def fetch(page: int, if_none_match: str | None) -> PageResponse:
            etag = f'"v{state["version"]}"'
            if if_none_match == etag:
                return PageResponse(304, etag, None, [], has_next=False)
            if state["version"] == 1:
                items = [
                    {"id": 1, "name": "validate", "status": "in_progress", "conclusion": None},
                    {"id": 2, "name": "history", "status": "completed", "conclusion": "success"},
                ]
            else:
                items = [
                    {"id": 1, "name": "validate", "status": "completed", "conclusion": "success"},
                    {"id": 2, "name": "history", "status": "completed", "conclusion": "success"},
                ]
            return PageResponse(200, etag, 2, items, has_next=False)

        poll1 = aggregate_paginated_jobs(fetch, poll_timestamp="2026-12-16T18:00:00+09:00")
        self.assertEqual(poll1["diff_count"], 2)
        self.assertFalse(poll1["aggregation_complete"])

        # Poll 2: unchanged -> 304 Not Modified, zero diff
        poll2 = aggregate_paginated_jobs(
            fetch,
            previous_etags=poll1["next_etags"],
            previous_snapshot=poll1["snapshot"],
            poll_timestamp="2026-12-16T18:01:00+09:00",
        )
        self.assertTrue(poll2["all_not_modified"])
        self.assertEqual(poll2["etag_log"][0]["status_code"], 304)
        self.assertEqual(poll2["diff_count"], 0)

        # Poll 3: job 1 completes -> 200 OK, only job 1 reported in diff
        state["version"] = 2
        poll3 = aggregate_paginated_jobs(
            fetch,
            previous_etags=poll2["next_etags"],
            previous_snapshot=poll2["snapshot"],
            poll_timestamp="2026-12-16T18:02:00+09:00",
        )
        self.assertFalse(poll3["all_not_modified"])
        self.assertEqual(poll3["etag_log"][0]["status_code"], 200)
        self.assertTrue(poll3["aggregation_complete"])
        self.assertEqual(poll3["diff_count"], 1)
        self.assertEqual(poll3["diffs"][0]["id"], 1)


def main() -> int:
    parser = argparse.ArgumentParser(description="CI full-page aggregator and ETag diff monitor.")
    parser.add_argument("--self-test", action="store_true", help="Run built-in mock unit tests")
    args = parser.parse_args()
    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(CiFullAggregatorTests)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if result.wasSuccessful() else 1
    parser.error("Specify --self-test (real GitHub API wiring is applied by Claude in runtime)")
    return 2


if __name__ == "__main__":
    sys.exit(main())
