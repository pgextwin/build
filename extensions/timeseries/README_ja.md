# timeseries

[English](README.md) | 日本語

[ChuckHend/pg_timeseries](https://github.com/ChuckHend/pg_timeseries)（`v0.2.1`、バージョン `0.2.1`、SQL `default_version` `0.2.1`、純 SQL/PLpgSQL の時系列データ管理 API 拡張機能）の pgextwin 中央 Windows x64 定義です。

- 対象 PostgreSQL メジャーバージョン: `15`、`16`、`17`、`18`（上流 CI は `installcheck` が PG 16〜18、deb/rpm パッケージが PG 15〜18。PG 19 は上流未検証のため対象外）
- 依存 PostgreSQL 拡張機能: `pg_cron`（`shared_preload_libraries = 'pg_cron'` が必要）および `pg_partman`（いずれも pgextwin で別途配布済み。`timeseries` を有効化する前に対応する `pg_cron` と `pg_partman` の Windows パッケージを導入してください）
- 任意拡張機能: `citus_columnar`（`apply_compression_policy` 用）および `pg_ivm`（`make_view_incremental` 用）は任意です。パーティショニング・リテンション・`first()`・`last()`・`locf()`・`date_bin_table()` の基本機能は `pg_cron` と `pg_partman` のみで動作します
- 導入手順: 先に `pg_cron`（`shared_preload_libraries = 'pg_cron'` を設定）と `pg_partman` を導入し、`share/extension/*` を PostgreSQL の `share/extension` ディレクトリに配置したうえで、`CREATE EXTENSION pg_partman; CREATE EXTENSION pg_cron; CREATE EXTENSION timeseries;` を実行してください
- ライセンス: PostgreSQL License（[licenses/LICENSE](licenses/LICENSE)）。
