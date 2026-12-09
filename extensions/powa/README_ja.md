# powa

[English](README.md) | 日本語

[powa-team/powa-archivist](https://github.com/powa-team/powa-archivist)（`REL_5_3_0`、バージョン `5.3.0`、SQL `default_version` `5.3.0`、直接 MSVC `cl`/`link` アダプターでビルドする PostgreSQL Workload Analyzer コア拡張機能）の pgextwin 中央 Windows x64 定義です。

- 対象 PostgreSQL メジャーバージョン: `15`、`16`、`17`、`18`、`19`
- 依存 PostgreSQL 拡張機能: `plpgsql`、`pg_stat_statements`、`btree_gist`（いずれも PostgreSQL 本体・contrib に同梱）
- 実行時要件: `postgresql.conf` の `shared_preload_libraries` に `pg_stat_statements` と `powa` を登録し（`shared_preload_libraries = 'pg_stat_statements,powa'`）、PostgreSQL を再起動してください（PoWA バックグラウンドワーカーおよび `pg_stat_statements` のロードに必要です）
- 導入手順: `lib/powa.dll` と `share/extension/*` を PostgreSQL の各ディレクトリに配置し、`shared_preload_libraries = 'pg_stat_statements,powa'`（デフォルトの `powa` データベース以外を使う場合は `powa.database` も）を設定して PostgreSQL を再起動したうえで、`CREATE EXTENSION powa CASCADE;` を実行してください
- ライセンス: PostgreSQL License（[licenses/LICENSE](licenses/LICENSE)）。
