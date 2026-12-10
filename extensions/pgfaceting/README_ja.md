# pgfaceting

[English](README.md) | 日本語

[cybertec-postgresql/pgfaceting](https://github.com/cybertec-postgresql/pgfaceting)（`v0.2.0`、バージョン `0.2.0`、Roaring Bitmap 転置インデックスによる高速ファセット集計を提供する純 SQL/PLpgSQL 拡張機能）の pgextwin 中央 Windows x64 定義です。

- 対象 PostgreSQL メジャーバージョン: `15`、`16`、`17`、`18`、`19`（上流に CI マトリクスがないため pgextwin Windows CI で検証）
- 拡張機能メタデータ: `schema = 'faceting'`、`relocatable = false`、`requires = 'roaringbitmap'`、`superuser = false`、`default_version = '0.2.0'`、純 SQL/PLpgSQL（ネイティブ DLL や `shared_preload_libraries` は不要）
- 実行時依存関係: `roaringbitmap`（`ChenHuajun/pg_roaringbitmap`、非同梱）が必要です。先に対応する `roaringbitmap` パッケージを導入してください
- 導入手順: `share/extension/*` を PostgreSQL の `share/extension` ディレクトリに配置し、`CREATE EXTENSION roaringbitmap; CREATE EXTENSION pgfaceting;` を実行します
- ライセンス: BSD-3-Clause（[licenses/LICENSE](licenses/LICENSE)）。
