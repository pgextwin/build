# pg_failover_slots

[English](README.md) | 日本語

[EnterpriseDB/pg_failover_slots](https://github.com/EnterpriseDB/pg_failover_slots)（`v1.2.1`、バージョン `1.2.1`、直接 MSVC `cl`/`link` アダプターでビルドする DLL のみの事前ロード共有ライブラリ）の pgextwin 中央 Windows x64 定義です。

- 対象 PostgreSQL メジャーバージョン: `15`、`16`、`17`、`18`（PostgreSQL 19 は上流 PR #68 の対応待ちのため除外）
- 実行時要件: `shared_preload_libraries = 'pg_failover_slots'`（`CREATE EXTENSION` 不要、SQL ファイルなし）
- ライセンス: PostgreSQL License。詳細は [licenses/LICENSE](licenses/LICENSE) を参照してください。
