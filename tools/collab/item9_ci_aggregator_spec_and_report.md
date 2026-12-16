# 項目 9（M3）: CI 全件集計・失敗早期報告・ETag ポーリング記録 仕様および試験報告

## 成果物
- 集計・差分モジュール: `m3_ci_full_aggregator.py`

## 1. 実装仕様
- **全ページ取得**: `has_next` が `false` になるまで `page=1..N` を全件取得（1ページ目 100 件で打ち切らない）。
- **job ID 一意性と `total_count` 照合**:
  - 取得済みジョブ ID の重複を `duplicate_job_ids`（`DUPLICATE_JOB_ID`）として検出。
  - `unique_job_count == reported_total_count` を照合し、不一致時は `TOTAL_COUNT_MISMATCH` を記録して `aggregation_complete = false` とする。
- **失敗早期報告＋集計未完明示**:
  - `queued` / `in_progress` 等の未完ジョブが残っていても、`failure` / `timed_out` / `cancelled` / `action_required` を検出した時点で `early_failure_alert = true` を返す。
  - 同時に `aggregation_complete = false`, `pending_count`, `completed_count` を必ず明示し、全件確定と誤認させない。
- **ETag ポーリング記録と差分通知**:
  - 各ページの `If-None-Match` 送信値・HTTP ステータス（`304 Not Modified` / `200 OK`）・返却 ETag・時刻を `etag_log` に記録。
  - 全ページ `304` 時は `all_not_modified = true`・`diff_count = 0` で通知抑止、`200` 時は前回スナップショットから `(status, conclusion)` が変化したジョブのみを `diffs` として出力。

## 2. 実測試験結果（モック入力）
コマンド: `python3 m3_ci_full_aggregator.py --self-test`
- 結果: **4/4 PASS（0.001s, EXIT=0）**
  - `test_full_pagination_250_jobs_all_success`: ok（3ページ 250 件全件取得・一意性・`total_count` 一致）
  - `test_duplicate_job_id_and_total_count_mismatch_detected`: ok（重複 ID および `total_count` 不一致を検出し `aggregation_complete=False`）
  - `test_early_failure_alert_with_incomplete_aggregation_flag`: ok（進行中 1 件残存下で失敗 1 件を早期検知＋`aggregation_complete=False` 明示）
  - `test_etag_304_not_modified_and_200_diff_notification`: ok（`304` 抑止と `200` 遷移時の差分 1 件抽出）

## 3. 未確認点
- 実 GitHub REST API（`gh api` / HTTP `Link` ヘッダ + `If-None-Match`）への接続アダプタ結線と、実環境でのレート制限消費量実測（実環境適用は Claude が実施）。
