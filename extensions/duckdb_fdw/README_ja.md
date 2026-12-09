# duckdb_fdw

[English](README.md) | 日本語

[alitrack/duckdb_fdw](https://github.com/alitrack/duckdb_fdw)（`v2.0.2`、バージョン `2.0.2`、SQL `default_version` `2.0.2`、ピン留めした `duckdb/duckdb` `v2.0.1` 共有ライブラリに対して直接 MSVC `cl`/`link` アダプターでビルドする DuckDB 外部データラッパー）の pgextwin 中央 Windows x64 定義です。

- 対象 PostgreSQL メジャーバージョン: `15`、`16`、`17`、`18`、`19`
- 導入手順: `lib/duckdb_fdw.dll`、`lib/duckdb.dll`、`share/extension/*` を PostgreSQL の各ディレクトリに配置し、`CREATE EXTENSION duckdb_fdw;` を実行してください（`shared_preload_libraries` は不要です）
- ライセンス: MIT（`duckdb_fdw`: [licenses/LICENSE](licenses/LICENSE)、DuckDB `v2.0.1` ランタイム: [licenses/LICENSE-duckdb](licenses/LICENSE-duckdb)）。
