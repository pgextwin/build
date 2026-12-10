# pgq

[English](README.md) | 日本語

[pgq/pgq](https://github.com/pgq/pgq)（`v3.5.2`、バージョン `3.5.2`、SQL `default_version` `3.5.2`、PostgreSQL 向け汎用ロックレスキュー拡張機能）の pgextwin 中央 Windows x64 定義です。

- 対象 PostgreSQL メジャーバージョン: `15`、`16`、`17`、`18`、`19`
- 同梱バイナリ・SQL: `lib/pgq_lowlevel.dll`、`lib/pgq_triggers.dll`、`share/extension/pgq.control`、および生成済み `pgq--3.5.2.sql` とアップグレードスクリプト（`3.2`〜`3.5.1`・`unpackaged` → `3.5.2`）
- control 設定: `schema = 'pg_catalog'`、`superuser = true`、`relocatable = false`（`shared_preload_libraries` の設定は不要です）
- ticker / maintenance 分離: 外部デーモン `pgqd`（ticker）は本パッケージに**同梱しません**。定期的な tick 生成（`pgq.ticker()`）およびメンテナンス（`pgq.maint_rotate_tables_step1()`、`pgq.maint_rotate_tables_step2()`、`pgq.maint_retry_events()`）は、pgextwin で別途配布している `pg_cron` 等の外部スケジューラから定期実行する前提です
- 導入手順: `lib/*.dll` を PostgreSQL の `lib` ディレクトリへ、`share/extension/*` を `share/extension` ディレクトリへ配置し、スーパーユーザー権限で `CREATE EXTENSION pgq;` を実行してください
- ライセンス: ISC（[licenses/LICENSE](licenses/LICENSE)）。
