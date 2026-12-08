# pg_textsearch

[English](README.md) | 日本語

[timescale/pg_textsearch](https://github.com/timescale/pg_textsearch)（`v1.6.1`、バージョン `1.6.1`、直接 MSVC `cl`/`link` アダプターでビルドする BM25 全文検索インデックス DLL + SQL 拡張機能）の pgextwin 中央 Windows x64 定義です。

- 対象 PostgreSQL メジャーバージョン: `17`、`18`、`19` のみ（PostgreSQL `15`〜`16` は上流非対応です）
- 実行前提: `postgresql.conf` の `shared_preload_libraries` に `pg_textsearch` を追加して PostgreSQL を再起動した後、`CREATE EXTENSION pg_textsearch;` を実行してください
- ライセンス: PostgreSQL License。詳細は [licenses/LICENSE](licenses/LICENSE) および [licenses/NOTICE](licenses/NOTICE) を参照してください。
