# 項目 8（M1/M2）: 手番台帳・許可待ち・報告済み状態差分通知 仕様および試験報告

## 成果物
- 検証スクリプト: `m1_m2_turn_ledger_validator.py`

## 1. 記録様式（JSON 配列）
各要素（手番台帳エントリ）に以下を必須とする。
- `target`（string, 一意）: 対象識別子（例: `build#1025`, `catalog#676`）
- `stage`（string）: 工程（例: `ci-verification`, `merge-approval`）
- `owner`（string）: 現在の担当者（例: `gemini`, `claude`, `sol`, `muse`）
- `next_action`（string）: 次操作の具体内容
- `evidence`（non-empty string[]）: 実測証拠（コミット SHA、check-runs 件数等）
- `release_condition`（string）: 次工程へ進むための解除条件
- `state`（enum）: `active` / `waiting_approval` / `blocked` / `completed`
- `updated_at`（ISO-8601 + タイムゾーン）: 最終更新時刻

### 許可待ち追加フィールド
- `state == "waiting_approval"` 時:
  - `approval_first_seen_at`（必須, ISO-8601 + TZ）: 許可待ち初見時刻
  - `approval_decision`（必須, `pending` / `approved` / `denied` / `escalated`）: 判断状態
- `approval_decision == "approved"` かつ再開時（または `active` 復帰時）:
  - `resume_confirmed_at`（必須, ISO-8601 + TZ）: 再開確認時刻。`resume_confirmed_at >= approval_first_seen_at` を強制

### 報告済み状態の差分通知
- `compute_reported_state_diff(previous_reported, current_ledger)` が `stage`, `owner`, `next_action`, `evidence`, `release_condition`, `state`, `approval_decision`, `resume_confirmed_at` を比較し、`ADDED` / `CHANGED` / `REMOVED` のみを通知対象とする。`updated_at` のみ更新され実質変化がない項目は `suppressed_targets` として通知を抑止する。

## 2. 実測試験結果（モック入力）
コマンド: `python3 m1_m2_turn_ledger_validator.py --self-test`
- 結果: **6/6 PASS（0.000s, EXIT=0）**
  - `test_valid_active_and_waiting_approval_entries`: ok
  - `test_missing_required_fields_rejected`: ok
  - `test_waiting_approval_requires_first_seen_and_decision`: ok
  - `test_resume_confirmation_monotonic_and_required`: ok
  - `test_duplicate_target_rejected`: ok
  - `test_reported_state_diff_suppresses_unchanged`: ok

## 3. 未確認点
- Claude 側の実運用ディレクトリ・既存台帳ファイルへの組み込みと、実運用データでのスキーマ移行確認（実環境適用は Claude が実施）。
