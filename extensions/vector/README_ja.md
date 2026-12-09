# vector (pgvector)

[English](README.md) | 日本語

[pgvector/pgvector](https://github.com/pgvector/pgvector) の pgextwin Windows x64 向け central 宣言です（`v1.0.0`、バージョン `1.0.0`、SQL `default_version` `1.0.0`、無改変の上流ソースを MSVC `cl`/`link` で `/O2 /fp:fast` 直接ビルド）。

- 対象 PostgreSQL メジャーバージョン: `15`, `16`, `17`, `18`, `19`
- 実行時要件: `shared_preload_libraries` の設定は不要で、そのまま `CREATE EXTENSION vector;` を実行できます
- Windows 向け補足: 上流 `Makefile.win` の 21 本の C ソースをパッチなしで MSVC `/O2 /fp:fast` 直接ビルドし、`sql/vector.sql` から生成した `vector--1.0.0.sql` と 42 本のアップグレードスクリプト（`0.1.0` 〜 `1.0.0`）を同梱します
- インストール手順: `lib/vector.dll` と `share/extension/*` を PostgreSQL の該当ディレクトリに配置した後、`CREATE EXTENSION vector;` を実行してください
- ライセンス: PostgreSQL License（[licenses/LICENSE](licenses/LICENSE)）
