# pgbouncer_fdw

[English](README.md) | 日本語

[CrunchyData/pgbouncer_fdw](https://github.com/CrunchyData/pgbouncer_fdw)（`v1.4.0`、バージョン `1.4.0`、SQL `default_version` `1.4.0`、PgBouncer の統計ビュー照会および管理コマンド実行を SQL から行う純 SQL/PLpgSQL 拡張機能）の pgextwin 中央 Windows x64 定義です。

- 対象 PostgreSQL メジャーバージョン: `15`、`16`、`17`、`18`、`19`
- 依存 PostgreSQL 拡張機能: `dblink`（PostgreSQL contrib 同梱のため別途パッケージ導入は不要）
- 実行時の注意: 純 SQL/PLpgSQL 拡張機能（`relocatable = false`、ネイティブ DLL および `shared_preload_libraries` 設定は不要）。実際の統計取得には `CREATE SERVER ... FOREIGN DATA WRAPPER dblink_fdw` で接続可能な PgBouncer インスタンスが必要です
- 導入手順: `share/extension/*` を PostgreSQL の `share/extension` ディレクトリに配置し、`CREATE EXTENSION dblink; CREATE EXTENSION pgbouncer_fdw;`（または `CREATE EXTENSION pgbouncer_fdw CASCADE;`）を実行してください
- ライセンス: PostgreSQL License（[licenses/LICENSE](licenses/LICENSE)）。
