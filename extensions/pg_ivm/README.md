# pg_ivm

[日本語](README_ja.md) | English

`sraoss/pg_ivm` v1.17 を Windows（x64）向けに中央収容したものです。PostgreSQL 15〜19 を対象とし、増分マテリアライズドビュー（IMMV）を提供します。

## 上流

- リポジトリ: `sraoss/pg_ivm`
- ref: `v1.17`
- バージョン: `1.17`
- コミット: `678c37861080aa221b859cefaca98725646dbf7c`
- 制御ファイルの `default_version`: `1.17`

## 含まれるもの

- `pg_ivm.dll`（`lib/pg_ivm.dll` へインストール）
- `pg_ivm.control` と SQL ファイル 19 本（`share/extension/` へインストール）
- インストールスクリプトは `pg_ivm--1.0.sql` と `pg_ivm--1.10.sql`。
- 残り 17 本は `1.0→1.1` から `1.16→1.17` までの隣接アップグレードスクリプト。
- `CREATE EXTENSION pg_ivm` は `1.10` をインストールした後、`1.17` まで順にアップグレードします。
- `licenses/LICENSE`（上流の `LICENSE` とバイト同一。アーカイブでは `LICENSE` として同梱）
- 上流 `README.md`（アーカイブでは `UPSTREAM-README.md` として同梱）

## ビルド

`adapter.ps1` が次の手順でビルドします。

- SHA 検証済みの上流チェックアウトを MSVC x64 + Meson 1.8.3 + Ninja 1.11.1.4 でビルドします。Meson と Ninja は pip でピン留めしたバージョン（`meson==1.8.3`、`ninja==1.11.1.4`）を使います。
- PostgreSQL 19 のみ、PostgreSQL ヘッダーのために Meson へ `-Dc_std=c11` を渡します。
- 生成する `pgextwin.exports.def`（先頭行は `LIBRARY pg_ivm`）で、監査済みの SQL 呼び出し可能関数 8 個（`create_immv`、`get_immv_def`、`IVM_immediate_before`、`IVM_immediate_maintenance`、`IVM_prevent_immv_change`、`ivm_visible_in_prestate`、`refresh_immv`、`restore_immv`）と `Pg_magic_func` / `_PG_init`、および各関数の `pg_finfo_<関数>` をエクスポートします。`vs_module_defs` は `meson.build` の `shared_module(module_name, ...)` ブロック内、`dependencies: postgres_lib,` 行の直後に挿入します。
- ビルド済み DLL のエクスポートと依存関係を検査します。
- PG14 専用の互換性修正（`createas.c` や生成済み `ruleutils_14.c` への編集）は中央収容の対象外（PG15〜19 のみ）のため適用しません。

## テスト

- `tests/smoke-test.ps1` は使い捨てクラスターを作り、元表に 2 行を用意して拡張機能を作成し、`pgivm.create_immv` で増分マテリアライズドビューを作ります。元表へ 1 行追加した後、ビューに行数と合計が反映されることを確認してから後片付けします。
- `tests/test-contract.json` は Test Contract v2 の契約で、拡張機能の読み込みとバージョン確認、増分マテリアライズドビューのシナリオを定義します。

## ライセンス

PostgreSQL 式の許容的ライセンスです。詳細は `licenses/LICENSE` を参照してください。

## リリース

想定タグ: `pg_ivm/v1.17-windows.1`（資産 21 件）
