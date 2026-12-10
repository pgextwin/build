# pgfr_analyze

[English](README.md) | 日本語

[neptunestation-com/pg_flight_recorder](https://github.com/neptunestation-com/pg_flight_recorder)（`v2.32.1`、バージョン `2.32.1`、SQL `default_version` `2.32.1`、純 SQL/PLpgSQL）の分析・レポート拡張機能 `pgfr_analyze` の pgextwin 中央 Windows x64 定義です。

- 対象 PostgreSQL メジャーバージョン: `15`、`16`、`17`、`18`（上流 README および `.github/workflows/test.yml` で PG 15〜18 を検証済み。PG 19 は上流未検証のため対象外）
- 依存 PostgreSQL 拡張機能: `pgfr_record`（および間接依存の `pg_cron`、`shared_preload_libraries = 'pg_cron'` が必要。いずれも pgextwin で別途配布）
- 対になる拡張機能: `pgfr_record`（本リポジトリに別エントリとして登録）
- 導入手順: 先に対応する `pg_cron` と `pgfr_record` の Windows パッケージを導入し、`share/extension/*` を PostgreSQL の `share/extension` ディレクトリに配置したうえで、`CREATE EXTENSION pg_cron; CREATE EXTENSION pgfr_record; CREATE EXTENSION pgfr_analyze;` を実行してください
- ライセンス: Apache License 2.0（[licenses/LICENSE](licenses/LICENSE)、[licenses/NOTICE](licenses/NOTICE)）。
