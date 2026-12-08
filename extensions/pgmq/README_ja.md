# pgmq

[English](README.md) | 日本語

[pgmq/pgmq](https://github.com/pgmq/pgmq)（`v1.13.2`、バージョン `1.13.2`、SQL/PLpgSQL のみで構成される軽量メッセージキュー拡張機能）の pgextwin 中央 Windows x64 定義です。

- 対象 PostgreSQL メジャーバージョン: `15`、`16`、`17`、`18`、`19`
- 導入手順: `share/extension/*` を PostgreSQL の `share/extension` ディレクトリに配置し、`CREATE EXTENSION pgmq;` を実行してください（ネイティブ DLL や `shared_preload_libraries` は不要です。`pgmq.create_partitioned` によるパーティションキューを使う場合は別途 `pg_partman` を導入してください）
- ライセンス: PostgreSQL License。詳細は [licenses/LICENSE](licenses/LICENSE) を参照してください。
