# pg_stat_monitor

[日本語](README_ja.md) | English

`percona/pg_stat_monitor` `2.4.1` を Windows（x64）向けに中央収容したものです。PostgreSQL 15〜19 を対象とし、バケット単位のクエリ統計・ヒストグラム監視機能を提供します（実行には `shared_preload_libraries = 'pg_stat_monitor'` が必要です）。

## 上流

- リポジトリ: `percona/pg_stat_monitor`
- ref: `2.4.1`
- バージョン: `2.4.1`
- コミット: `33eeadf2a4b7bfe9797fbd867d506a4c0cb176db`
- 制御ファイルの `default_version`: `2.4`

## 含まれるもの

- `pg_stat_monitor.dll`（`lib/pg_stat_monitor.dll` へインストール）
- `pg_stat_monitor.control` と SQL ファイル 6 本（`share/extension/` へインストール）
  - インストールスクリプト: `pg_stat_monitor--2.0.sql`
  - アップグレードスクリプト: `pg_stat_monitor--1.0--2.0.sql`、`pg_stat_monitor--2.0--2.1.sql`、`pg_stat_monitor--2.1--2.2.sql`、`pg_stat_monitor--2.2--2.3.sql`、`pg_stat_monitor--2.3--2.4.sql`
  - `CREATE EXTENSION pg_stat_monitor` は `2.0` をインストールした後、`2.4` まで順にアップグレードします。
- `licenses/LICENSE`（上流の `LICENSE` とバイト同一、1,196 バイト、SHA-256 `1a94605104f52be73514fd42937d68d347b42a6d51ff8c3414d7d3107f9b7ed8`。アーカイブでは `LICENSE` として同梱）
- 上流 `README.md`（アーカイブでは `UPSTREAM-README.md` として同梱）

## ビルド

`adapter.ps1` が次の手順でビルドします。

- SHA 検証済みの上流チェックアウトを使い捨てディレクトリへ複製し、`scripts/msvc-direct-build.ps1` の共通 MSVC 環境解決ヘルパーを用いて MSVC x64 + Meson 1.8.3 + Ninja 1.11.1.4（pip ピン留め）でビルドします。
- 上流の `meson.build` は PostgreSQL の contrib ツリー内前提のため、期待する C ソース集合（`src/pg_stat_monitor.c`、`src/hash_query.c`、`src/guc.c`）を `src/*.c` および上流 `meson.build` と照合（ドリフト時は fail closed）したうえで、単独ビルド用の狭い `meson.build` を生成し `vs_module_defs: 'pgextwin.exports.def'` を配線します。
- 互換修正は次の 2 件のみメジャーゲート付きで狭く適用し、期待文脈が変わっていた場合は fail closed します。
  1. `src/hash_query.c` の `dsa_create_in_place` 呼び出し（1 箇所のみ確認し呼び出し全体を置換。PG19+ は `LWLockNewTrancheId("pg_stat_monitor_dsa")`、PG15〜18 は `LWLockNewTrancheId()`）。
  2. PG15 のみ `src/pg_stat_monitor.c` の `#include <sys/resource.h>` をガード付きで置換し、PG15 サーバーヘッダーの `rusagestub.h` を解決（PG16〜19 には適用しない）。
- PostgreSQL 19 のみ、PostgreSQL ヘッダーのために Meson へ `-Dc_std=c11` を渡します。
- ピン専用のレビュー済みエクスポート監査（`PG_FUNCTION_INFO_V1` 宣言 12 件：SQL 参照 9 件＋C 側宣言のみ 3 件）と `PG_MODULE_MAGIC_EXT`（PG18〜19）/ `PG_MODULE_MAGIC`（PG15〜17）分岐および `_PG_init` を検証したうえで `pgextwin.exports.def` を生成し、ビルド済み `pg_stat_monitor.dll` のエクスポート集合と依存関係を検査します。

## テスト

- `tests/smoke-test.ps1` はメジャーごとに分離クラスタを作成し、`shared_preload_libraries=pg_stat_monitor` を指定して起動します。`CREATE EXTENSION pg_stat_monitor` 後に `pg_extension.extversion = '2.4'` と `pg_stat_monitor_version()` を確認し、識別可能なワークロード実行後に `pg_stat_monitor` ビューで収集エントリ（`calls >= 1`・`bucket` 非空）が観測できることを検証して後片付けします。
- `tests/test-contract.json` は Test Contract v2 の契約で、上記 2 シナリオを `sql-result` エビデンスとして定義します。

## ライセンス

PostgreSQL 式の許容的ライセンスです。詳細は [licenses/LICENSE](licenses/LICENSE) を参照してください。

## リリース

想定中央タグ: `pg_stat_monitor/v2.4.1-windows.1`（資産 21 件）
