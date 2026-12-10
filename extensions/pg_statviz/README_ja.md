# pg_statviz

[English](README.md) | 日本語

[vyruss/pg_statviz](https://github.com/vyruss/pg_statviz)（`v1.2.1`、バージョン `1.2.1`、SQL `default_version` `1.2`、純 SQL/PLpgSQL の統計スナップショット・時系列分析拡張機能）の pgextwin 中央 Windows x64 定義です。

- 対象 PostgreSQL メジャーバージョン: `15`、`16`、`17`、`18`、`19`（上流 CI は PostgreSQL 13〜19 をテスト）
- 拡張機能メタデータ: `schema = pgstatviz`、`relocatable = false`、`default_version = '1.2'`、純 SQL/PLpgSQL（ネイティブ DLL や `shared_preload_libraries` は不要）
- 同梱範囲: PostgreSQL SQL 拡張本体（`pg_statviz.control`、`pg_statviz--1.2.sql` および `0.1`〜`1.2` のアップグレード連鎖）のみを同梱します。付随する Python 可視化・AI ユーティリティ（`src/pg_statviz/`）は同梱しないため、必要に応じて別途 Python/pip で導入してください
- 導入手順: `share/extension/*` を PostgreSQL の `share/extension` ディレクトリに配置し、`CREATE EXTENSION pg_statviz;` を実行した後、`SELECT pgstatviz.snapshot();` でスナップショットを取得します
- ライセンス: PostgreSQL License（[licenses/LICENSE](licenses/LICENSE)）。
