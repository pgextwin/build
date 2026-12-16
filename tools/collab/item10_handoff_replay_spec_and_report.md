# 項目 10（M4/M5）: 引き継ぎ・停滞リプレイ試験 仕様および試験報告

## 成果物
- リプレイ検証スクリプト: `m4_m5_handoff_stall_replay.py`

## 1. 実装仕様
- **JSONL LF 厳格検証・全行パース**: `parse_jsonl_lf_strict(raw_bytes)` が `\r` / `\r\n` 混入を即拒否し、空行以外の全行を JSON オブジェクトとしてパース（破損行は行番号付きでエラー）。
- **未処理（`unprocessed`）とテーマ待ち（`waiting_theme`）の厳密分離**:
  - `waiting_theme` は別枠（`waiting_theme_count` / `waiting_theme`）に集計し、`unprocessed_count` および `stalled` 判定対象から除外。
- **担当別停滞判定**:
  - 既定閾値（変更可能）: `claude: 15m`, `gemini: 20m`, `sol: 30m`, `muse: 120m`。
  - 評価基準時刻 `as_of` 時点で `unprocessed` または `in_progress` のまま担当別閾値を超過したタスクのみを `stalled` に計上。

## 2. 実測試験結果（モック入力）
コマンド: `python3 m4_m5_handoff_stall_replay.py --self-test`
- 結果: **3/3 PASS（0.001s, EXIT=0）**
  - `test_strict_lf_jsonl_parsing_rejects_crlf_and_bad_json`: ok（CRLF 拒否、3行目破損 JSON 検出）
  - `test_unprocessed_and_waiting_theme_separation_and_per_owner_stall`: ok（`claude` 18分超過で停滞、`gemini` 18分は閾値20分未満で非停滞、`waiting_theme` 90分は非停滞・別枠分離、`sol` 35分超過で停滞）
  - `test_checkpoint_replay_progression`: ok（`unprocessed` → `waiting_theme` → `unprocessed` 再開後の時系列リプレイで各チェックポイント判定を確認）

## 3. 未確認点
- 実運用 JSONL ログ（実案件の過去履歴）に対する全件リプレイと、担当別閾値の実運用チューニング（実環境適用は Claude が実施）。
