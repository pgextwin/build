# anon

[English](README.md) | 日本語

[dalibo/postgresql_anonymizer](https://gitlab.com/dalibo/postgresql_anonymizer) の pgextwin Windows x64 向け central 宣言です（`3.4.0`、バージョン `3.4.0`、SQL `default_version` `3.4.0`、Rust / `cargo-pgrx` 拡張機能）。

- 対象 PostgreSQL メジャーバージョン: `15`, `16`, `17`, `18`, `19`
- 実行時要件: `shared_preload_libraries`（または `session_preload_libraries`）に `anon` を追加したうえで、`CREATE EXTENSION anon;` と `SELECT anon.init();` を実行してください
- ビルド補足: `anon` は Rust / `pgrx` 製拡張です（`Cargo.toml` は `pgrx = "0.19.3"`、`Cargo.lock` は `pgrx = "0.19.5"` を固定）。`cargo pgrx package` が `anon.control` の `@CARGO_VERSION@` を `3.4.0` に置換し、`sql/` 配下（PG17 以降は `sql/catalog_PG17_plus.sql` を含む）を組み込んだ `anon--3.4.0.sql` を生成します
- インストール手順: `lib/anon.dll`、`share/extension/anon.control`、`share/extension/anon--3.4.0.sql`、`share/extension/anon/*.csv` を PostgreSQL の該当ディレクトリに配置し、`shared_preload_libraries = 'anon'` を設定して再起動した後、`CREATE EXTENSION anon; SELECT anon.init();` を実行してください
- ライセンス: PostgreSQL License（[licenses/LICENSE](licenses/LICENSE)）
