# 項目 11（M6）: ボード同期の前後 JSON 差分検査 仕様および試験報告

## 成果物

* 差分検査・上書き防止スクリプト: `m6_board_sync_diff_guard.py`

## 1. 実装仕様

* **所有フィールドのみ更新**: 同期元ごとの許可フィールド（`owned_item_fields` / `owned_root_fields`）以外が変更された場合、`UNOWNED_FIELD_MUTATION` として拒否。

* **古い値上書き防止**:

  * 変更があった既存項目について `after.updated_jst <= before.updated_jst` または `after.revision < before.revision` の場合、`STALE_OVERWRITE_REJECTED` として拒否。

* **保存後全差分と `updated_jst` 前進確認**:

  * `recursive_json_diff(before, after)` で全変更パス（`ADDED` / `REMOVED` / `CHANGED`）を列挙。

  * 差分が 1 件以上ある場合、ルートおよび変更項目の `updated_jst` が厳密な JST（`+09:00`）形式で前進していることを検証。差分ゼロ時は `no_op: true` として不要なタイムスタンプ更新を要求しない。

## 2. 実測試験結果（モック入力）

コマンド: `python3 m6_board_sync_diff_guard.py --self-test`

* 結果: **4/4 PASS（0.000s, EXIT=0）**

  * `test_owned_fields_update_and_jst_advancement_passes`: ok（所有フィールド 5 差分・JST 前進で PASS）

  * `test_unowned_field_mutation_rejected`: ok（非所有 `owner_decision` 改変を `UNOWNED_FIELD_MUTATION` で拒否）

  * `test_stale_overwrite_timestamp_and_revision_rejected`: ok（ルート JST 未前進・項目 JST 逆行・revision 逆行の 3 件を `STALE_OVERWRITE_REJECTED` で拒否）

  * `test_noop_board_sync_passes_without_requiring_timestamp_bump`: ok（無変更 no-op 同期を確認）

## 3. 未確認点

* 実運用ボード JSON スキーマ（実ファイルパス・実フィールド名・ロック機構）への統合と保存フック組み込み（実環境適用は Claude が実施）。